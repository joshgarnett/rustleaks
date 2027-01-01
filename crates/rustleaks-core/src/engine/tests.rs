use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;

use base64::Engine as _;
use serde_json::Value;

use super::*;
use crate::config::ConfigLoader;

fn engine(config: &str) -> Engine {
    Engine::builder(ConfigLoader::new().load_toml(config).unwrap())
        .build()
        .unwrap()
}

fn source_location(newlines: &[usize], raw: &[u8], start: usize, end: usize) -> SourceLocation {
    super::source_location(newlines, raw, start, end, &Cell::new(None))
}

// Simple capture-first extraction that the optimized code is compared with.
// The explicit table below states the expected results independently.
fn reference_extract_secret<'a>(
    regex: &GoRegex,
    matched: &'a [u8],
    secret_group: i64,
) -> Option<ExtractedSecret<'a>> {
    let Some(captures) = regex.captures(matched) else {
        return Some(ExtractedSecret {
            bytes: matched,
            span: Some(ByteSpan {
                start: 0,
                end: matched.len(),
            }),
        });
    };
    if captures.spans().len() < 2 {
        return Some(ExtractedSecret {
            bytes: matched,
            span: Some(ByteSpan {
                start: 0,
                end: matched.len(),
            }),
        });
    }
    if secret_group > 0 {
        let index = usize::try_from(secret_group).ok()?;
        let span = captures.spans().get(index)?;
        return match span {
            Some(span) => Some(ExtractedSecret {
                bytes: matched.get(span.start..span.end)?,
                span: Some(*span),
            }),
            None => Some(ExtractedSecret {
                bytes: matched.get(..0)?,
                span: None,
            }),
        };
    }
    let span = captures
        .spans()
        .iter()
        .skip(1)
        .flatten()
        .find(|span| span.start != span.end)
        .copied()
        .unwrap_or(ByteSpan {
            start: 0,
            end: matched.len(),
        });
    Some(ExtractedSecret {
        bytes: matched.get(span.start..span.end)?,
        span: Some(span),
    })
}

type ExtractedView<'a> = Option<(&'a [u8], Option<(usize, usize)>)>;

fn extracted_view(extracted: Option<ExtractedSecret<'_>>) -> ExtractedView<'_> {
    extracted.map(|secret| (secret.bytes, secret.span.map(|span| (span.start, span.end))))
}

#[test]
fn extract_secret_preserves_every_group_and_search_branch() {
    const WHOLE_ABC: ExtractedView<'static> = Some((b"abc", Some((0, 3))));
    const INNER_B: ExtractedView<'static> = Some((b"b", Some((1, 2))));
    let cases: &[(&str, &[u8], i64, ExtractedView<'static>)] = &[
        // Without a group, a hit and a miss both yield the whole slice and
        // no secret-group value is consulted.
        ("abc", b"abc", 0, WHOLE_ABC),
        ("abc", b"abc", 1, WHOLE_ABC),
        ("abc", b"abc", 99, WHOLE_ABC),
        ("abc", b"abc", -1, WHOLE_ABC),
        ("^zzz$", b"abc", 0, WHOLE_ABC),
        ("^zzz$", b"abc", 1, WHOLE_ABC),
        ("(?:a)(?:b)c", b"abc", 1, WHOLE_ABC),
        (".", b"\xff\xfe", 0, Some((b"\xff\xfe", Some((0, 2))))),
        ("", b"", 0, Some((b"", Some((0, 0))))),
        ("^x$", b"", 3, Some((b"", Some((0, 0))))),
        // A group makes the search and every secret-group branch reachable.
        ("a(b)c", b"abc", 0, INNER_B),
        ("a(b)c", b"abc", 1, INNER_B),
        ("a(b)c", b"abc", -1, INNER_B),
        ("a(b)c", b"abc", 2, None),
        // A failed search returns before the secret group is validated.
        ("^(a)$", b"abc", 0, WHOLE_ABC),
        ("^(a)$", b"abc", 7, WHOLE_ABC),
        // Nonparticipating groups are empty without a span.
        ("a(b)?c", b"ac", 1, Some((b"", None))),
        ("a(b)?c", b"ac", 0, Some((b"ac", Some((0, 2))))),
        // Empty participating groups keep their span, and are skipped by
        // the first-nonempty fallback.
        ("a()c", b"ac", 1, Some((b"", Some((1, 1))))),
        ("a()c", b"ac", 0, Some((b"ac", Some((0, 2))))),
        ("(x?)(y)", b"y", 1, Some((b"", Some((0, 0))))),
        ("(x?)(y)", b"y", 0, Some((b"y", Some((0, 1))))),
        ("(x?)(y)", b"y", 2, Some((b"y", Some((0, 1))))),
        // Offsets are reported in the original source bytes.
        ("(.)x", b"\xffx", 1, Some((b"\xff", Some((0, 1))))),
        ("(.)x", b"\xc3\xa9x", 1, Some((b"\xc3\xa9", Some((0, 2))))),
    ];
    // A scratch is reused only by repeated searches of one expression.
    let regexes = cases
        .iter()
        .map(|(pattern, ..)| (*pattern, GoRegex::compile(pattern).unwrap()))
        .collect::<BTreeMap<_, _>>();
    let mut scratches = BTreeMap::<&str, Option<CaptureScratch>>::new();
    for &(pattern, matched, group_index, expected) in cases.iter().chain(cases.iter().rev()) {
        let regex = &regexes[pattern];
        let label = format!("{pattern} on {matched:?}, group {group_index}");
        assert_eq!(
            extracted_view(reference_extract_secret(regex, matched, group_index)),
            expected,
            "reference {label}",
        );
        assert_eq!(
            extracted_view(extract_secret(regex, matched, group_index, &mut None)),
            expected,
            "fresh {label}",
        );
        let shared = scratches.entry(pattern).or_default();
        for attempt in ["first", "repeated"] {
            assert_eq!(
                extracted_view(extract_secret(regex, matched, group_index, shared)),
                expected,
                "{attempt} shared {label}",
            );
        }
    }
}

#[test]
fn groupless_extraction_does_not_allocate_capture_scratch() {
    let groupless = GoRegex::compile("(?:a)bc").unwrap();
    let mut scratch = None;
    assert!(extract_secret(&groupless, b"abc", 1, &mut scratch).is_some());
    assert!(scratch.is_none());
    let grouped = GoRegex::compile("a(b)c").unwrap();
    assert!(extract_secret(&grouped, b"abc", 1, &mut scratch).is_some());
    assert!(scratch.is_some());
}

#[test]
fn candidates_in_one_rule_pass_do_not_share_capture_results() {
    let detector = engine(
        r#"
[[rules]]
id = "probe"
regex = "(a)|(b)"
secretGroup = 2
"#,
    );
    let outcome = detector.scan_fragment(&Fragment::new(b"a b a"), &ScanOptions::default());
    assert!(outcome.is_complete());
    let observed = outcome
        .findings()
        .iter()
        .map(|finding| {
            (
                finding.match_text().as_bytes(),
                finding.secret().as_bytes(),
                finding.secret_range(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        observed,
        [
            (b"a".as_slice(), b"".as_slice(), FindingRange::Unavailable),
            (
                b"b".as_slice(),
                b"b".as_slice(),
                FindingRange::Exact(ByteRange::new(2, 3).unwrap()),
            ),
            (b"a".as_slice(), b"".as_slice(), FindingRange::Unavailable),
        ]
    );
}

#[test]
fn groupless_rules_keep_trimmed_whole_match_secrets_and_ranges() {
    let detector = engine(
        r"
[[rules]]
id = 'probe'
regex = '''(?s)\A\nZX9\n\z'''
",
    );
    let outcome = detector.scan_fragment(&Fragment::new(b"\nZX9\n"), &ScanOptions::default());
    assert!(outcome.is_complete());
    let [finding] = outcome.findings() else {
        panic!("expected one finding, got {}", outcome.findings().len());
    };
    // The search over the trimmed slice misses; the secret stays trimmed.
    assert_eq!(finding.secret().as_bytes(), b"ZX9");
    assert_eq!(
        finding.secret_range(),
        FindingRange::Exact(ByteRange::new(1, 4).unwrap())
    );
    assert_eq!(
        finding.match_range(),
        FindingRange::Exact(ByteRange::new(1, 4).unwrap())
    );
}

// Simple per-rule map lookup that the optimized code is compared with.
fn reference_keyword_gate_open(
    rule: &CompiledRule,
    keyword_ids: &BTreeMap<String, usize>,
    matched_keywords: &[bool],
) -> bool {
    rule.keywords.is_empty()
        || rule.keywords.iter().any(|keyword| {
            keyword_ids
                .get(keyword)
                .is_some_and(|index| matched_keywords[*index])
        })
}

fn prefilter_keyword_ids(config: &CompiledConfig) -> BTreeMap<String, usize> {
    config
        .keywords
        .iter()
        .filter(|keyword| !keyword.is_empty())
        .cloned()
        .enumerate()
        .map(|(index, keyword)| (keyword, index))
        .collect()
}

#[test]
fn keyword_indexes_match_the_reference_lookup_for_every_matched_subset() {
    let detector = Engine::builder(config_with_empty_keywords(
        r#"
[[rules]]
id = "a-two"
regex = "A"
keywords = ["Alpha", "beta"]
[[rules]]
id = "b-repeated"
regex = "B"
keywords = ["beta", "beta"]
[[rules]]
id = "c-none"
regex = "C"
[[rules]]
id = "d-empty"
regex = "D"
keywords = ["<empty>"]
[[rules]]
id = "e-empty-and-real"
regex = "E"
keywords = ["<empty>", "gamma"]
[[rules]]
id = "f-go-lowercase"
regex = "F"
keywords = ["\U0000212Aey", "\U00000130x"]
"#,
    ))
    .build()
    .unwrap();
    let keyword_ids = prefilter_keyword_ids(&detector.config);
    assert_eq!(
        keyword_ids.keys().map(String::as_str).collect::<Vec<_>>(),
        ["alpha", "beta", "gamma", "ix", "key"]
    );
    assert_eq!(detector.keyword_count, keyword_ids.len());
    assert_eq!(
        detector.rule_keyword_indexes.len(),
        detector.config.rules.len()
    );
    for mask in 0_u32..(1 << keyword_ids.len()) {
        let matched = (0..keyword_ids.len())
            .map(|index| mask & (1 << index) != 0)
            .collect::<Vec<_>>();
        for (rule, indexes) in detector
            .config
            .rules
            .values()
            .zip(&detector.rule_keyword_indexes)
        {
            assert_eq!(
                keyword_gate_open(rule, indexes, &matched),
                reference_keyword_gate_open(rule, &keyword_ids, &matched),
                "rule {}, mask {mask:b}",
                rule.id,
            );
        }
    }
    // Stated independently of both implementations.
    let rules = &detector.config.rules;
    let indexes = |id: &str| {
        let ordinal = rules.keys().position(|rule| rule == id).unwrap();
        &*detector.rule_keyword_indexes[ordinal]
    };
    assert_eq!(indexes("a-two"), [0, 1]);
    assert_eq!(indexes("b-repeated"), [1, 1]);
    assert!(indexes("c-none").is_empty());
    assert!(indexes("d-empty").is_empty());
    assert_eq!(indexes("e-empty-and-real"), [2]);
    assert_eq!(indexes("f-go-lowercase"), [4, 3]);
    let none = [false; 5];
    assert!(keyword_gate_open(
        &rules["c-none"],
        indexes("c-none"),
        &none
    ));
    assert!(!keyword_gate_open(
        &rules["d-empty"],
        indexes("d-empty"),
        &[true; 5]
    ));
}

#[test]
fn default_rule_keyword_indexes_match_the_reference_lookup() {
    let detector = Engine::builder(ConfigLoader::new().load_default().unwrap())
        .build()
        .unwrap();
    let keyword_ids = prefilter_keyword_ids(&detector.config);
    assert_eq!(detector.keyword_count, keyword_ids.len());
    assert_eq!(
        detector.rule_keyword_indexes.len(),
        detector.config.rules.len()
    );
    for (rule, indexes) in detector
        .config
        .rules
        .values()
        .zip(&detector.rule_keyword_indexes)
    {
        let expected = rule
            .keywords
            .iter()
            .filter_map(|keyword| keyword_ids.get(keyword).copied())
            .collect::<Vec<_>>();
        assert_eq!(&**indexes, expected.as_slice(), "rule {}", rule.id);
    }
}

#[test]
fn keyword_gates_and_work_units_are_pinned() {
    let detector = Engine::builder(config_with_empty_keywords(
        r#"
[[rules]]
id = "a-two"
regex = "TOK"
keywords = ["alpha", "beta"]
[[rules]]
id = "b-one"
regex = "TOK"
keywords = ["beta"]
[[rules]]
id = "c-none"
regex = "TOK"
[[rules]]
id = "d-empty"
regex = "TOK"
keywords = ["<empty>"]
[[rules]]
id = "e-miss"
regex = "TOK"
keywords = ["gamma"]
"#,
    ))
    .build()
    .unwrap();
    let outcome = detector.scan_fragment(&Fragment::new(b"beta TOK"), &ScanOptions::default());
    assert!(outcome.is_complete());
    assert_eq!(
        outcome
            .findings()
            .iter()
            .map(|finding| finding.rule_id().as_bytes())
            .collect::<Vec<_>>(),
        [
            b"a-two".as_slice(),
            b"b-one".as_slice(),
            b"c-none".as_slice()
        ]
    );
    // One pass start, one emitted keyword, three admitted rules, and one
    // content match for each admitted rule.
    assert_eq!(outcome.usage().work_units(), 1 + 1 + 3 + 3);
}

#[test]
fn extended_base64_options_preserve_defaults_and_decoded_byte_admission() {
    use crate::model::Base64Mode;

    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Base64Mode>();
    assert_send_sync::<ScanOptions>();
    assert_eq!(Base64Mode::default(), Base64Mode::Compatible);
    assert_eq!(ScanOptions::default().base64_mode(), Base64Mode::Compatible);
    let detector = engine(
        r#"
[[rules]]
id = "binary-base64"
regex = 'token=(AB12)'
secretGroup = 1
"#,
    );
    let fragment = Fragment::new(b"+///AHRva2VuPUFCMTIhIQ==");
    let compatible = ScanOptions::builder().max_decode_depth(1).build();
    assert!(
        detector
            .scan_fragment(&fragment, &compatible)
            .findings()
            .is_empty()
    );
    let disabled = ScanOptions::builder()
        .base64_mode(Base64Mode::Extended)
        .build();
    assert!(
        detector
            .scan_fragment(&fragment, &disabled)
            .findings()
            .is_empty()
    );
    let options = ScanOptions::builder()
        .base64_mode(Base64Mode::Extended)
        .max_decode_depth(1)
        .build();
    let admitted = detector.scan_fragment_controlled(
        &fragment,
        &options,
        &ScanControl::unlimited().with_budget(ScanBudget::unlimited().max_decoded_bytes(16)),
    );
    assert!(admitted.is_complete());
    assert_eq!(admitted.usage().decoded_bytes(), 16);
    assert_eq!(admitted.findings().len(), 1);
    assert_eq!(admitted.findings()[0].secret().as_bytes(), b"AB12");
    assert_eq!(
        admitted.findings()[0].match_text().as_bytes(),
        b"token=AB12"
    );
    let rejected = detector.scan_fragment_controlled(
        &fragment,
        &options,
        &ScanControl::unlimited().with_budget(ScanBudget::unlimited().max_decoded_bytes(15)),
    );
    assert!(rejected.findings().is_empty());
    assert_eq!(rejected.usage().decoded_bytes(), 0);
    assert!(matches!(
        rejected.termination(),
        Some(ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::DecodedBytes,
            limit: 15,
            consumed: 0,
            requested: 16,
        })
    ));
    let cancelled =
        detector.scan_fragment_controlled(&fragment, &options, &ScanControl::cancellable(&|| true));
    assert!(cancelled.findings().is_empty());
    assert_eq!(cancelled.termination(), Some(&ScanTermination::Cancelled));
}

#[test]
fn keyword_flags_from_one_pass_do_not_admit_a_later_decoded_pass() {
    // The keyword exists only in the encoded spelling, so it is absent from
    // the decoded pass where the rule's expression would otherwise match.
    let encoded = base64::engine::general_purpose::STANDARD.encode(b"hello world, hello");
    assert!(encoded.to_ascii_lowercase().contains("agvsbg8g"));
    let detector = engine(
        r#"
[[rules]]
id = "control"
regex = "hello"
[[rules]]
id = "encoded-keyword"
regex = "hello"
keywords = ["agvsbg8g"]
"#,
    );
    let options = ScanOptions::builder().max_decode_depth(1).build();
    let outcome = detector.scan_fragment(&Fragment::new(encoded.as_bytes()), &options);
    assert!(outcome.is_complete());
    assert_eq!(outcome.findings().len(), 2);
    for finding in outcome.findings() {
        assert_eq!(finding.rule_id().as_bytes(), b"control");
    }
}

// Simple ordered-map computation that the optimized code is compared with.
fn reference_shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = BTreeMap::<char, usize>::new();
    for character in go_chars(bytes) {
        *counts.entry(character).or_default() += 1;
    }
    let inverse_length = 1.0 / usize_to_f64(bytes.len());
    counts.values().fold(0.0, |entropy, count| {
        let frequency = usize_to_f64(*count) * inverse_length;
        entropy - frequency * frequency.log2()
    })
}

/// The defining sum over counts given in ascending symbol order.
fn entropy_of_ordered_counts(counts: &[usize], byte_length: usize) -> f64 {
    let inverse_length = 1.0 / usize_to_f64(byte_length);
    counts.iter().fold(0.0, |entropy, count| {
        let frequency = usize_to_f64(*count) * inverse_length;
        entropy - frequency * frequency.log2()
    })
}

#[test]
fn entropy_values_are_specified_by_exact_bits() {
    for (input, expected_bits) in [
        // Empty, and every single-symbol input, has zero entropy.
        (b"".as_slice(), 0_u64),
        (b"a".as_slice(), 0),
        (b"aaaa".as_slice(), 0),
        (b"\x00".as_slice(), 0),
        (b"\x7f\x7f".as_slice(), 0),
        // Equal frequencies with exact powers of two.
        (b"ab".as_slice(), 1.0_f64.to_bits()),
        (b"abcd".as_slice(), 2.0_f64.to_bits()),
        (b"\x00\x7f".as_slice(), 1.0_f64.to_bits()),
        // Non-ASCII input divides by byte length, not symbol count.
        ("\u{e9}".as_bytes(), 0.5_f64.to_bits()),
        // Each invalid byte is one replacement symbol.
        (b"\xff\xfe".as_slice(), 0),
        (b"\xffa".as_slice(), 1.0_f64.to_bits()),
    ] {
        let actual = shannon_entropy(input);
        assert_eq!(actual.to_bits(), expected_bits, "{input:?}");
        assert_eq!(reference_shannon_entropy(input).to_bits(), expected_bits);
    }
    let every_ascii = (0_u8..128).collect::<Vec<_>>();
    assert_eq!(
        shannon_entropy(&every_ascii).to_bits(),
        7.0_f64.to_bits(),
        "all 128 ASCII symbols with equal frequency",
    );
}

#[test]
fn ascii_entropy_sums_counts_in_ascending_symbol_order() {
    // The input lists the most frequent symbol first. These counts make
    // the sum depend on its order, so the expected bits take the counts
    // in ascending symbol order, independent of how the input is arranged.
    let counts = [1, 3, 5_usize];
    let mut input = Vec::new();
    for (symbol, count) in (b'a'..=b'c').zip(&counts).rev() {
        input.extend(std::iter::repeat_n(symbol, *count));
    }
    let expected = entropy_of_ordered_counts(&counts, input.len());
    assert_eq!(shannon_entropy(&input).to_bits(), expected.to_bits());
    assert_eq!(
        reference_shannon_entropy(&input).to_bits(),
        expected.to_bits()
    );
}

#[test]
fn entropy_histogram_is_bit_identical_to_the_reference_map() {
    let check = |input: &[u8]| {
        assert_eq!(
            shannon_entropy(input).to_bits(),
            reference_shannon_entropy(input).to_bits(),
            "{input:?}",
        );
    };
    check(b"");
    for first in 0_u8..=255 {
        check(&[first]);
        for second in 0_u8..=255 {
            check(&[first, second]);
        }
    }
    for prefix in [b"".as_slice(), "\u{212a}".as_bytes(), "\u{130}".as_bytes()] {
        for tail in [b"".as_slice(), b"a", b"\xff", b"\xe2\x82"] {
            let mut input = prefix.to_vec();
            input.extend_from_slice(tail);
            check(&input);
        }
    }
    // Deterministic ASCII inputs over several alphabet and length sizes.
    let mut state = 0x9e37_79b9_u32;
    for alphabet in [1_u32, 2, 8, 64, 128] {
        for length in [1_usize, 2, 7, 31, 32, 33, 128, 1024] {
            for _ in 0..4 {
                let input = (0..length)
                    .map(|_| {
                        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        u8::try_from((state >> 8) % alphabet).unwrap()
                    })
                    .collect::<Vec<_>>();
                check(&input);
            }
        }
    }
}

#[test]
fn deferred_entropy_keeps_decisions_and_finding_values() {
    let detector = engine(
        r#"
[[rules]]
id = "threshold"
regex = "x(ab)x|y(abc)y"
entropy = 1.0
[[rules]]
id = "zero"
regex = "abcd"
[[rules]]
id = "zero-allowed"
regex = "abcd"
[[rules.allowlists]]
stopwords = ["abcd"]
"#,
    );
    let outcome =
        detector.scan_fragment(&Fragment::new(b"xabx yabcy abcd"), &ScanOptions::default());
    assert!(outcome.is_complete());

    let findings = outcome
        .findings()
        .iter()
        .map(|finding| {
            (
                finding.rule_id().as_bytes().to_vec(),
                finding.secret().as_bytes().to_vec(),
                finding.entropy().to_bits(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        findings,
        [
            (
                b"threshold".to_vec(),
                b"abc".to_vec(),
                entropy_to_f32(reference_shannon_entropy(b"abc")).to_bits(),
            ),
            (b"zero".to_vec(), b"abcd".to_vec(), 2.0_f32.to_bits()),
        ]
    );
}

#[test]
fn canonical_entropy_is_one_proven_go_admissible_value() {
    let mut bytes = Vec::new();
    for (index, byte) in (b'a'..=b'j').enumerate() {
        bytes.extend(std::iter::repeat_n(byte, index + 1));
    }
    let entropy = shannon_entropy(&bytes);
    assert_eq!(entropy.to_bits(), 0x4008_d443_070e_ac15);
    assert_eq!(entropy_to_f32(entropy).to_bits(), 0x4046_a218);
    assert!(entropy <= f64::from_bits(0x4008_d443_070e_ac15));
}

#[test]
fn newline_indices_preserve_literal_byte_boundaries() {
    for (raw, expected) in [
        (b"".as_slice(), vec![]),
        (b"\n".as_slice(), vec![0]),
        (b"\r".as_slice(), vec![]),
        (b"\r\n".as_slice(), vec![1]),
        (b"\xff\n\x80\r\xfe\n\0".as_slice(), vec![1, 5]),
        (b"1234567\n\x0b\n\x0b\r\n".as_slice(), vec![7, 9, 12]),
        (b"\x0b\n\x0b\n\x0b\n\x0b\n".as_slice(), vec![1, 3, 5, 7]),
        (b"\n\x0b\n\x0b\n\x0b\n\x0b".as_slice(), vec![0, 2, 4, 6]),
    ] {
        assert_eq!(newline_indices(raw), expected, "raw {raw:?}");
    }
    assert_eq!(newline_indices(&[b'\n'; 129]), (0..129).collect::<Vec<_>>());
}

#[test]
fn newline_indices_cover_every_byte_alignment_and_remainder() {
    for byte in 0..=u8::MAX {
        for alignment in 0..8 {
            for remainder in 0..8 {
                let length = 24 + remainder;
                let backing = vec![byte; alignment + length];
                let expected = if byte == b'\n' {
                    (0..length).collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                assert_eq!(
                    newline_indices(&backing[alignment..]),
                    expected,
                    "byte {byte}, alignment {alignment}, remainder {remainder}",
                );
            }
        }
    }
}

#[test]
fn newline_indices_keep_only_the_lf_in_every_chunk_position() {
    for length in 1..=40 {
        for newline in 0..length {
            // XOR with LF makes each neighbor 0x01. Borrowing during the
            // word test can mark it too, but it is not another newline.
            let mut raw = vec![0x0b; length];
            raw[newline] = b'\n';
            assert_eq!(newline_indices(&raw), vec![newline]);
        }
    }
}

#[test]
fn source_location_matches_expected_positions() {
    let raw = vec![b'x'; 57];
    let first = source_location(&[0, 40, 56], &raw, 35, 38);
    assert_eq!(
        (
            first.start_line,
            first.start_column,
            first.end_line,
            first.end_column,
            first.start_line_index,
            first.end_line_index,
        ),
        (1, 36, 1, 38, 0, 40)
    );
    let second = source_location(&[0, 40, 56], &raw, 40, 44);
    assert_eq!(
        (
            second.start_line,
            second.start_column,
            second.end_line,
            second.end_column,
            second.start_line_index,
            second.end_line_index,
        ),
        (2, 1, 2, 4, 40, 56)
    );
}

#[test]
fn source_location_preserves_newline_and_empty_span_edges() {
    let raw = b"a\nbc\nd\r";
    for (start, end, expected) in [
        (0, 0, (0, 0, 1, 0, 0, 1)),
        (0, 1, (0, 0, 1, 1, 0, 1)),
        (1, 1, (1, 1, 1, 1, 1, 4)),
        (1, 4, (1, 1, 1, 3, 1, 4)),
        (4, 4, (2, 2, 1, 0, 4, 4)),
        (4, 5, (2, 2, 1, 1, 4, 6)),
        (5, 6, (2, 2, 2, 2, 4, 6)),
        (0, 6, (0, 0, 1, 0, 0, 6)),
    ] {
        let location = source_location(&[1, 4], raw, start, end);
        assert_eq!(
            (
                location.start_line,
                location.end_line,
                location.start_column,
                location.end_column,
                location.start_line_index,
                location.end_line_index
            ),
            expected,
            "span {start}..{end}",
        );
    }
    assert_eq!(
        source_location(&[], b"", 0, 0),
        SourceLocation {
            start_line: 1,
            end_line: 1,
            start_column: 1,
            end_column: 0,
            start_line_index: 0,
            end_line_index: 0,
        }
    );
    assert_eq!(
        source_location(&[], b"ab", 0, 0),
        SourceLocation {
            start_line: 0,
            end_line: 0,
            start_column: 1,
            end_column: 0,
            start_line_index: 0,
            end_line_index: 2,
        }
    );
    assert_eq!(
        source_location(&[], b"ab", 2, 2),
        SourceLocation {
            start_line: 1,
            end_line: 1,
            start_column: 1,
            end_column: 0,
            start_line_index: 0,
            end_line_index: 2,
        }
    );
}

#[test]
fn last_position_puts_a_span_past_the_last_newline_on_the_last_line() {
    // Lines 0, 1 and 2 of "a\nbc\nd\r" start at offsets 0, 1 and 4. A
    // column on a later line counts from the newline that starts it, so
    // that newline has column 1.
    let raw = b"a\nbc\nd\r";
    for (name, start, end, expected) in [
        // Runs into the last line, which has no final newline: its last
        // byte is "d", column 2 of line 2.
        ("into the last line", 0, 6, (2, 2)),
        ("to the end", 2, 7, (2, 3)),
        // Ends with the last newline: column 1 of the next line, as a
        // span that ends with an earlier newline ends.
        ("with the last newline", 2, 5, (2, 1)),
        ("with an earlier newline", 0, 2, (1, 1)),
        // Other spans end at their end line and column.
        ("within line 1", 2, 4, (1, 3)),
        ("from line 0 to line 1", 0, 3, (1, 2)),
        ("within the last line", 5, 7, (2, 3)),
        ("empty", 0, 0, (0, 0)),
    ] {
        let location = source_location(&[1, 4], raw, start, end);
        assert_eq!(
            last_position(&[1, 4], &location, end),
            expected,
            "{name}: span {start}..{end}"
        );
    }
    // Without a newline, the whole fragment is line 0.
    let location = source_location(&[], b"ab", 0, 2);
    assert_eq!(last_position(&[], &location, 2), (0, 2));
}

#[test]
fn finding_location_gives_the_last_line_from_the_fragment_start_line() {
    let engine = engine(
        r"
        [[rules]]
        id = 'two-line'
        regex = '''alpha\s+(beta\w*)'''
        keywords = ['alpha']
        ",
    );
    let fragment = Fragment::builder(b"q\nalpha\n  betaXY".as_slice())
        .start_line(10)
        .build();
    let findings = engine
        .scan_fragment(&fragment, &ScanOptions::default())
        .into_findings();
    assert_eq!(findings.len(), 1);
    let location = findings[0].location();
    // Gitleaks values: the end line is the start line and the end column 0.
    assert_eq!(
        (
            location.start_line(),
            location.start_column(),
            location.end_line(),
            location.end_column()
        ),
        (11, 2, 11, 0)
    );
    // The match ends with "Y", in column 9 of the line after the start line.
    assert_eq!((location.last_line(), location.last_column()), (12, 9));
}

#[test]
fn indexed_location_matches_the_previous_loop_for_all_small_spans() {
    for length in 0..=8 {
        for mask in 0..(1 << length) {
            let raw = (0..length)
                .map(|index| {
                    if mask & (1 << index) == 0 {
                        b'x'
                    } else {
                        b'\n'
                    }
                })
                .collect::<Vec<_>>();
            let newlines = raw
                .iter()
                .enumerate()
                .filter_map(|(index, byte)| (*byte == b'\n').then_some(index))
                .collect::<Vec<_>>();
            let indexed = newline_indices(&raw);
            assert_eq!(indexed, newlines);
            for start in 0..=length {
                for end in start..=length {
                    assert_eq!(
                        source_location(&indexed, &raw, start, end),
                        linear_source_location(&newlines, &raw, start, end),
                        "length {length}, newline mask {mask}, span {start}..{end}"
                    );
                }
            }
        }
    }
}

// Simple linear version that the optimized code is compared with. The explicit
// edge cases above specify expected results independently of this loop.
fn linear_source_location(
    newlines: &[usize],
    raw: &[u8],
    start: usize,
    end: usize,
) -> SourceLocation {
    let fallback;
    let newlines = if newlines.is_empty() {
        fallback = [raw.len()];
        &fallback[..]
    } else {
        newlines
    };
    let mut previous = 0;
    let mut location = SourceLocation {
        start_line: 0,
        end_line: 0,
        start_column: 0,
        end_column: 0,
        start_line_index: 0,
        end_line_index: 0,
    };
    let mut line_set = false;
    let mut last_line = 0;
    for (line_number, &newline) in newlines.iter().enumerate() {
        last_line = line_number;
        if previous <= start && start < newline {
            line_set = true;
            location.start_line = line_number;
            location.end_line = line_number;
            location.start_column = start - previous + 1;
            location.start_line_index = previous;
            location.end_line_index = newline;
        }
        if previous < end && end <= newline {
            location.end_line = line_number;
            location.end_column = end - previous;
            location.end_line_index = newline;
        }
        previous = newline;
    }
    if !line_set {
        // The last line starts at the last newline, or at the start of a
        // fragment that has none.
        location.start_line_index = if raw.contains(&b'\n') { previous } else { 0 };
        location.start_column = start - previous + 1;
        location.end_column = end - previous;
        location.start_line = last_line + 1;
        location.end_line = last_line + 1;
        location.end_line_index = raw[end..]
            .iter()
            .position(|byte| matches!(byte, b'\n' | b'\r'))
            .map_or(raw.len(), |distance| end + distance);
    }
    if end > location.end_line_index {
        location.end_line_index = end;
    }
    location
}

#[test]
fn shared_line_cache_is_exact_bounded_and_weak() {
    let context = OriginalFragmentContext::default();
    let raw = vec![0xff; 8192];
    let first = context.admitted_line(&raw[..4096], 0, 4096);
    let again = context.admitted_line(&raw[..4096], 0, 4096);
    assert_eq!(first.as_bytes().as_ptr(), again.as_bytes().as_ptr());
    let weak = context.line.borrow().as_ref().unwrap().bytes.clone();
    let other = context.admitted_line(&raw[4096..], 4096, 8192);
    assert_ne!(first.as_bytes().as_ptr(), other.as_bytes().as_ptr());
    let other_fragment = OriginalFragmentContext::default();
    let independent = other_fragment.admitted_line(&raw[..4096], 0, 4096);
    assert_ne!(first.as_bytes().as_ptr(), independent.as_bytes().as_ptr());
    drop(first);
    drop(again);
    assert!(weak.upgrade().is_none());
    let weak = context.line.borrow().as_ref().unwrap().bytes.clone();
    drop(other);
    assert!(weak.upgrade().is_none());
    let short = context.admitted_line(b"short", 0, 5);
    assert_eq!(short.as_bytes(), b"short");
    assert!(
        context
            .line
            .borrow()
            .as_ref()
            .unwrap()
            .bytes
            .upgrade()
            .is_none()
    );
}

#[test]
fn decoded_and_raw_findings_share_only_the_original_line() {
    let detector = engine("[[rules]]\nid = 'r'\nregex = 'abcdefghijkl'\n");
    let mut raw = vec![b'.'; 4096];
    raw.extend_from_slice(b"abcdefghijkl YWJjZGVmZ2hpamts");
    let fragment = Fragment::new(raw);
    let options = ScanOptions::builder().max_decode_depth(1).build();
    let outcome = detector.scan_fragment(&fragment, &options);
    assert!(outcome.is_complete());
    assert_eq!(outcome.findings().len(), 2);
    for finding in outcome.findings() {
        assert_eq!(finding.line().as_bytes(), fragment.content().as_bytes());
        assert_eq!(finding.secret().as_bytes(), b"abcdefghijkl");
    }
    assert_eq!(
        outcome.findings()[0].line().as_bytes().as_ptr(),
        outcome.findings()[1].line().as_bytes().as_ptr()
    );
}

#[test]
fn cached_marker_results_use_exact_original_source_bounds() {
    let context = OriginalFragmentContext::default();
    let raw = b"Xrustleaks:allowY\nZgitleaks:allowQ\r\n\xff";
    for (start, end, expected) in [(1, 16, true), (1, 15, false), (2, 16, false), (0, 0, false)] {
        assert_eq!(
            context.has_allow_marker(&raw[start..end], start, end),
            expected
        );
    }
    for start in (0..=raw.len()).rev() {
        for end in start..=raw.len() {
            let line = &raw[start..end];
            let expected = contains_bytes(line, RUSTLEAKS_ALLOW_SIGNATURE)
                || contains_bytes(line, ALLOW_SIGNATURE);
            assert_eq!(context.has_allow_marker(line, start, end), expected);
            assert_eq!(context.has_allow_marker(line, start, end), expected);
        }
    }
}

#[test]
fn tail_search_reuses_only_its_inclusive_covered_interval() {
    let raw = b"\nAB\rCD\rEF";
    let cache = Cell::new(None);
    for (from, expected, interval) in [
        (1, 3, (1, 3)),
        (2, 3, (1, 3)),
        (3, 3, (1, 3)),
        (4, 6, (4, 6)),
        (6, 6, (4, 6)),
        (7, 9, (7, 9)),
        (9, 9, (7, 9)),
        (2, 3, (2, 3)),
        (0, 0, (0, 0)),
        (5, 6, (5, 6)),
    ] {
        assert_eq!(next_line_break(raw, from, &cache), expected);
        assert_eq!(cache.get(), Some(interval));
    }
}

#[test]
fn cached_locations_match_pinned_loop_for_reordered_crlf_and_empty_spans() {
    for raw in [b"".as_slice(), b"abc\rdef", b"\nAB\rCD\rEF", b"a\r\nb\nc\r"] {
        let newlines = raw
            .iter()
            .enumerate()
            .filter_map(|(index, byte)| (*byte == b'\n').then_some(index))
            .collect::<Vec<_>>();
        let spans = (0..=raw.len())
            .flat_map(|start| (start..=raw.len()).map(move |end| (start, end)))
            .collect::<Vec<_>>();
        let cache = Cell::new(None);
        for &(start, end) in spans.iter().chain(spans.iter().rev()) {
            assert_eq!(
                super::source_location(&newlines, raw, start, end, &cache),
                linear_source_location(&newlines, raw, start, end),
                "raw {raw:?}, span {start}..{end}",
            );
        }
    }
}

#[test]
fn marker_cache_checks_the_reported_line_and_the_disabled_option() {
    let detector = engine("[[rules]]\nid = 'probe'\nregex = 'ZX9'\n");
    let disabled = ScanOptions::builder().honor_allow_markers(false).build();
    for (raw, suppressed_count, offsets) in [
        (b"ZX9 rustleaks:allow ZX9".as_slice(), 0, vec![0, 20]),
        (b"rustleaks:allow\nZX9".as_slice(), 1, vec![16]),
        (
            b"rustleaks:allow\nZX9 rustleaks:allow".as_slice(),
            0,
            vec![16],
        ),
        (b"rustleaks:allow\nZX9\n".as_slice(), 1, vec![16]),
    ] {
        let fragment = Fragment::new(raw);
        let honored = detector.scan_fragment(&fragment, &ScanOptions::default());
        assert!(honored.is_complete());
        assert_eq!(honored.findings().len(), suppressed_count);
        assert_eq!(honored.usage().finding_records(), suppressed_count);
        assert_eq!(honored.usage().work_units(), offsets.len() + 2);
        let ignored = detector.scan_fragment(&fragment, &disabled);
        assert!(ignored.is_complete());
        assert_eq!(ignored.usage().work_units(), offsets.len() + 2);
        assert_eq!(ignored.usage().finding_records(), offsets.len());
        for (finding, start) in ignored.findings().iter().zip(offsets) {
            assert_eq!(
                finding.match_range().exact().unwrap().as_range(),
                start..start + 3
            );
        }
    }
}

#[test]
fn line_regex_memo_preserves_slice_length_invalid_bytes_and_multiline_anchors() {
    let detector = engine(
        r#"
[[rules]]
id = "probe"
regex = "ZX9"
[[allowlists]]
regexTarget = "line"
regexes = ['''^\x{FFFD}x$''', '''(?s)^A\nB\r\n$''']
"#,
    );
    let allowlist = &detector.config.allowlists[0];
    let malformed = b"\xffxx";
    let multiline = b"A\nB\r\n";
    let mut cache = Vec::new();
    for (line, expected) in [
        (&malformed[..2], true),
        (&malformed[..], false),
        (&multiline[..], true),
        (&multiline[..4], false),
        (&malformed[..2], true),
        (b"\xffx".as_slice(), true),
    ] {
        assert_eq!(
            line_regex_allowed(allowlist, line, 0, 1, &mut cache),
            expected
        );
        assert_eq!(allowlist.regex_allowed(line), expected);
        assert!(std::ptr::eq(cache[0].unwrap().line, line));
    }
    let mut empty = Vec::new();
    assert!(!line_regex_allowed(allowlist, b"", 0, 1, &mut empty));
    assert!(empty.is_empty());
}

#[test]
fn line_regex_memo_keeps_global_and_rule_predicates_and_conditions_separate() {
    let detector = engine(
        r#"
[[rules]]
id = "probe"
regex = "ZX9"
[[rules.allowlists]]
condition = "AND"
regexTarget = "line"
regexes = ['''RULE$''']
stopwords = ["accepted"]
commits = ["abc"]
paths = ['''^ok$''']
[[allowlists]]
condition = "OR"
regexTarget = "line"
regexes = ['''GLOBAL$''']
stopwords = ["override"]
"#,
    );
    let global = &detector.config.allowlists;
    let rule = &detector.config.rules["probe"].allowlists;
    let good = Fragment::builder(b"").file_path("ok").commit("ABC").build();
    let bad_path = Fragment::builder(b"")
        .file_path("other")
        .commit("ABC")
        .build();
    let bad_commit = Fragment::builder(b"")
        .file_path("ok")
        .commit("other")
        .build();
    let mut memo = LineAllowlistMemo::default();
    for (fragment, secret, line, expected) in [
        (
            &good,
            b"accepted".as_slice(),
            b"RULE".as_slice(),
            (false, true),
        ),
        (
            &good,
            b"other".as_slice(),
            b"RULE".as_slice(),
            (false, false),
        ),
        (
            &bad_path,
            b"accepted".as_slice(),
            b"RULE".as_slice(),
            (false, false),
        ),
        (
            &bad_commit,
            b"accepted".as_slice(),
            b"RULE".as_slice(),
            (false, false),
        ),
        (
            &good,
            b"override".as_slice(),
            b"RULE".as_slice(),
            (true, false),
        ),
        (
            &good,
            b"other".as_slice(),
            b"GLOBAL".as_slice(),
            (true, false),
        ),
        (
            &good,
            b"other".as_slice(),
            b"none".as_slice(),
            (false, false),
        ),
        (
            &good,
            b"accepted".as_slice(),
            b"RULE".as_slice(),
            (false, true),
        ),
    ] {
        let global_result =
            finding_allowed(fragment, b"ZX9", secret, line, global, &mut memo.global);
        let rule_result = finding_allowed(fragment, b"ZX9", secret, line, rule, &mut memo.rule);
        assert_eq!((global_result, rule_result), expected);
        assert_eq!(
            global_result,
            uncached_finding_allowed(fragment, b"ZX9", secret, line, global)
        );
        assert_eq!(
            rule_result,
            uncached_finding_allowed(fragment, b"ZX9", secret, line, rule)
        );
    }
    assert_eq!(memo.global.len(), 1);
    assert_eq!(memo.rule.len(), 1);
    assert!(!std::ptr::eq(
        memo.global[0].unwrap().allowlist,
        memo.rule[0].unwrap().allowlist
    ));
}

#[test]
fn non_line_allowlists_do_not_allocate_line_memo_slots() {
    let detector = engine(
        r#"
[[rules]]
id = "probe"
regex = "ZX9"
[[allowlists]]
regexTarget = "match"
regexes = ['''ZX9''']
"#,
    );
    let mut cache = Vec::new();
    assert!(finding_allowed(
        &Fragment::new(b""),
        b"ZX9",
        b"ZX9",
        b"line",
        &detector.config.allowlists,
        &mut cache,
    ));
    assert!(cache.is_empty());
}

#[test]
fn decoded_line_memo_uses_decoded_slices_and_does_not_escape_a_scan() {
    let config = r#"
[[rules]]
id = "probe"
regex = "ZX9"
[[allowlists]]
regexTarget = "line"
regexes = ['''^ZX9(?: ZX9){3}$''']
"#;
    let detector = engine(config);
    let decoded = b"ZX9 ZX9 ZX9 ZX9";
    let encoded = base64::engine::general_purpose::STANDARD.encode(decoded);
    let fragment = Fragment::new(encoded.as_bytes());
    let options = ScanOptions::builder().max_decode_depth(1).build();
    let suppressed = detector.scan_fragment(&fragment, &options);
    assert!(suppressed.is_complete());
    assert!(suppressed.findings().is_empty());
    assert_eq!(suppressed.usage().finding_records(), 0);
    assert_eq!(suppressed.usage().decoded_bytes(), decoded.len());
    let negative = engine(&config.replace("^ZX9(?: ZX9){3}$", "^ABSENT$"));
    let visible = negative.scan_fragment(&fragment, &options);
    assert!(visible.is_complete());
    assert_eq!(visible.findings().len(), 4);
    assert_eq!(visible.usage().finding_records(), 4);
    for finding in visible.findings() {
        assert_eq!(finding.match_text().as_bytes(), b"ZX9");
        assert_eq!(finding.secret().as_bytes(), b"ZX9");
        assert_eq!(finding.match_range(), FindingRange::Unavailable);
        assert_eq!(finding.secret_range(), FindingRange::Unavailable);
    }
    let next = detector.scan_fragment(&Fragment::new(b"ZX9"), &ScanOptions::default());
    assert!(next.is_complete());
    assert_eq!(next.findings().len(), 1);
}

// Simple uncached predicate that the local memo is compared with.
fn uncached_finding_allowed(
    fragment: &Fragment,
    full_match: &[u8],
    secret: &[u8],
    current_line: &[u8],
    allowlists: &[CompiledAllowlist],
) -> bool {
    allowlists.iter().any(|allowlist| {
        let target = match allowlist.regex_target {
            RegexTarget::Secret | RegexTarget::Unknown(_) => secret,
            RegexTarget::Match => full_match,
            RegexTarget::Line => current_line,
        };
        let regex = allowlist.regex_allowed(target);
        let stopword = allowlist.contains_stop_word(secret);
        match allowlist.condition {
            Condition::Or => regex || stopword,
            Condition::And => {
                let commit = allowlist.commit_allowed(fragment.commit().as_bytes());
                let path = allowlist.path_allowed(fragment.file_path().as_bytes())
                    || (!fragment.windows_file_path().is_empty()
                        && allowlist.path_allowed(fragment.windows_file_path().as_bytes()));
                (!allowlist.commits.is_empty())
                    .then_some(commit)
                    .into_iter()
                    .chain((!allowlist.paths.is_empty()).then_some(path))
                    .chain((!allowlist.regexes.is_empty()).then_some(regex))
                    .chain((!allowlist.stop_words.is_empty()).then_some(stopword))
                    .all(|check| check)
            }
            Condition::Unknown(_) => false,
        }
    })
}

#[test]
fn joined_allowlist_flags_and_stopword_presence_match_go() {
    let config = ConfigLoader::new()
        .load_toml(
            r#"
[[rules]]
id = "probe"
regex = '''.+'''

[[allowlists]]
paths = ['''(?i)foo''', '''BAR''']
regexes = ['''(?i)foo''', '''BAR''']
stopwords = ["he", "she", "FaKe", "ÉCOLE", "�"]
"#,
        )
        .unwrap();
    let allowlist = &config.allowlists[0];
    assert!(allowlist.path_allowed(b"bar"));
    assert!(allowlist.regex_allowed(b"bar"));
    assert!(allowlist.contains_stop_word(b"she"));
    assert!(allowlist.contains_stop_word(b"prefix FAKE suffix"));
    assert!(allowlist.contains_stop_word("prefix ÉCOLE suffix".as_bytes()));
    assert!(allowlist.contains_stop_word(b"\xff"));
    assert!(!allowlist.contains_stop_word(b"real"));

    let empty = ConfigLoader::new()
        .load_toml(
            r#"
[[rules]]
id = "probe"
regex = '''.+'''

[[allowlists]]
stopwords = [""]
"#,
        )
        .unwrap();
    assert!(!empty.allowlists[0].contains_stop_word(b"nonempty"));
}

#[test]
fn allowlist_phases_path_only_bypass_and_windows_guard_are_explicit() {
    // `^$` matches the empty secret of a path-only finding, so the finding
    // is reported only because regex allowlists skip path-only findings.
    let path_only = engine(
        r#"
[[rules]]
id = "path-only"
path = '''secret\.txt$'''

[[rules.allowlists]]
regexes = ['''^$''']
"#,
    );
    assert_eq!(
        path_only
            .scan_fragment(
                &Fragment::builder(b"ignored".to_vec())
                    .file_path("secret.txt")
                    .build(),
                &ScanOptions::default(),
            )
            .findings()
            .len(),
        1
    );

    let path_and_stopword = engine(
        r#"
[[rules]]
id = "path-only"
path = '''secret\.txt$'''

[[rules.allowlists]]
condition = "AND"
paths = ['''secret\.txt$''']
stopwords = ["ignored"]
"#,
    );
    assert_eq!(
        path_and_stopword
            .scan_fragment(
                &Fragment::builder(b"ignored".to_vec())
                    .file_path("secret.txt")
                    .build(),
                &ScanOptions::default(),
            )
            .findings()
            .len(),
        1
    );

    let path_early = engine(
        r#"
[[rules]]
id = "path-only"
path = '''secret\.txt$'''

[[rules.allowlists]]
condition = "AND"
paths = ['''secret\.txt$''']
"#,
    );
    assert!(
        path_early
            .scan_fragment(
                &Fragment::builder(b"ignored".to_vec())
                    .file_path("secret.txt")
                    .build(),
                &ScanOptions::default(),
            )
            .findings()
            .is_empty()
    );

    let windows_guard = engine(
        r#"
[[rules]]
id = "content"
regex = '''TOKEN'''

[[allowlists]]
paths = ['''C:\\secret\.txt$''']
"#,
    );
    let windows_only = Fragment::builder(b"TOKEN".to_vec())
        .windows_file_path(r"C:\secret.txt")
        .build();
    assert_eq!(
        windows_guard
            .scan_fragment(&windows_only, &ScanOptions::default())
            .findings()
            .len(),
        1
    );
    let dual = Fragment::builder(b"TOKEN".to_vec())
        .file_path("secret.txt")
        .windows_file_path(r"C:\secret.txt")
        .build();
    assert!(
        windows_guard
            .scan_fragment(&dual, &ScanOptions::default())
            .findings()
            .is_empty()
    );
}

#[test]
fn generic_filter_ignores_file_columns_and_end_geometry() {
    let generic = Finding::builder()
        .rule_id("preGeNeRiCpost")
        .location(Location::new(7, 7, 90, 99).unwrap())
        .file("generic.txt")
        .commit("same")
        .match_text("abc")
        .secret("abc")
        .build()
        .unwrap();
    let specific = Finding::builder()
        .rule_id("specific")
        .location(Location::new(7, 8, 1, 1).unwrap())
        .file("specific.txt")
        .commit("same")
        .match_text("xxabcxx")
        .secret("xxabcxx")
        .build()
        .unwrap();

    let filtered = filter_findings(&ReplacedBy::default(), vec![generic, specific]);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].rule_id().as_bytes(), b"specific");
}

// Simple quadratic filters that the optimized code is compared with. The
// explicit cases below state the expected results independently.
fn reference_filter_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let include = reference_include(&findings, findings.len());
    apply_finding_filter(findings, include)
}

fn reference_is_generic(finding: &Finding) -> bool {
    contains_bytes(
        &go_lowercase_bytes(finding.rule_id().as_bytes()),
        b"generic",
    )
}

/// Whether `other` suppresses the generic `finding`, written from the
/// definition: another non-generic rule with the same commit whose secret
/// contains the generic secret, and whose exact secret range contains the
/// generic one, on any start line. Two findings without an exact range must
/// also start on the same line, and compare bytes only, unless both are in
/// decoded text, which also needs overlapping locations. One with an exact
/// range never suppresses or is suppressed by one without.
fn reference_suppresses(finding: &Finding, other: &Finding) -> bool {
    let decoded = |finding: &Finding| {
        finding
            .tags()
            .iter()
            .any(|tag| tag.as_bytes().starts_with(b"decoded:"))
    };
    let ranges = match (finding.secret_range(), other.secret_range()) {
        (FindingRange::Exact(generic), FindingRange::Exact(specific)) => {
            specific.start() <= generic.start() && generic.end() <= specific.end()
        }
        (FindingRange::Unavailable, FindingRange::Unavailable) => {
            let (a, b) = (finding.location(), other.location());
            let overlap = (a.start_line(), a.start_column()) <= (b.last_line(), b.last_column())
                && (b.start_line(), b.start_column()) <= (a.last_line(), a.last_column());
            a.start_line() == b.start_line() && (!(decoded(finding) && decoded(other)) || overlap)
        }
        _ => false,
    };
    finding.commit() == other.commit()
        && finding.rule_id() != other.rule_id()
        && contains_bytes(other.secret().as_bytes(), finding.secret().as_bytes())
        && !reference_is_generic(other)
        && ranges
}

/// The retained flags of the first `prefix` findings when only those are
/// returned: a generic finding is removed only by a finding in the prefix.
fn reference_include(findings: &[Finding], prefix: usize) -> Vec<bool> {
    findings[..prefix]
        .iter()
        .map(|finding| {
            !reference_is_generic(finding)
                || !findings[..prefix]
                    .iter()
                    .any(|other| reference_suppresses(finding, other))
        })
        .collect()
}

/// The expected poll schedule of the cancellable filter, stated from its
/// contract rather than its code: one poll per finding classified, one
/// per finding indexed when any finding is generic, then per finding one
/// poll plus, for a generic finding, one poll per candidate compared, in
/// list order, up to and including the first suppressor. The candidates
/// of a generic finding are the non-generic findings with its commit whose
/// range [`reference_ranges_can_suppress`] accepts, and for findings
/// without an exact range, with its start line.
/// Returns the polls spent on the index and, for each finding, the poll
/// count after which it is decided.
fn expected_filter_polls(findings: &[Finding]) -> (usize, Vec<usize>) {
    let any_generic = findings.iter().any(reference_is_generic);
    let index = findings.len() * if any_generic { 2 } else { 1 };
    let mut polls = index;
    let mut decided = Vec::new();
    for finding in findings {
        polls += 1;
        if reference_is_generic(finding) {
            for other in findings.iter().filter(|other| {
                !reference_is_generic(other)
                    && (finding.secret_range().is_exact()
                        || other.location().start_line() == finding.location().start_line())
                    && other.commit() == finding.commit()
                    && reference_ranges_can_suppress(finding, other)
            }) {
                polls += 1;
                if reference_suppresses(finding, other) {
                    break;
                }
            }
        }
        decided.push(polls);
    }
    (index, decided)
}

/// Whether the secret ranges alone let `other` suppress the generic
/// `finding`: neither has an exact range, or both have one and the range
/// of `other` contains the generic range.
fn reference_ranges_can_suppress(finding: &Finding, other: &Finding) -> bool {
    match (finding.secret_range(), other.secret_range()) {
        (FindingRange::Unavailable, FindingRange::Unavailable) => true,
        (FindingRange::Exact(generic), FindingRange::Exact(specific)) => {
            specific.start() <= generic.start() && generic.end() <= specific.end()
        }
        _ => false,
    }
}

fn filter_probe(rule_id: &[u8], start_line: usize, commit: &[u8], secret: &[u8]) -> Finding {
    Finding::builder()
        .rule_id(rule_id)
        .location(Location::new(start_line, start_line, 1, 1).unwrap())
        .commit(commit)
        .match_text(secret)
        .secret(secret)
        .build()
        .unwrap()
}

/// A probe whose secret has an exact range that starts at `start`.
fn filter_probe_at(
    rule_id: &[u8],
    start_line: usize,
    commit: &[u8],
    secret: &[u8],
    start: usize,
) -> Finding {
    let range = FindingRange::Exact(ByteRange::from_start_len(start, secret.len()).unwrap());
    Finding::builder()
        .rule_id(rule_id)
        .location(Location::new(start_line, start_line, 1, 1).unwrap())
        .commit(commit)
        .match_text(secret)
        .secret(secret)
        .match_range(range)
        .secret_range(range)
        .build()
        .unwrap()
}

fn generic_filter_prototypes() -> Vec<Finding> {
    vec![
        filter_probe(b"generic-a", 1, b"c", b"ab"),
        filter_probe(b"GENERIC-Upper", 1, b"c", b"ab"),
        // U+0130 lowercases to one ASCII i under Go's simple mapping.
        filter_probe("gener\u{130}c-dot".as_bytes(), 1, b"c", b"xaby"),
        // Invalid rule-ID bytes still lowercase around their replacement.
        filter_probe(b"\xffGeneric", 1, b"c", b""),
        filter_probe(b"specific-1", 1, b"c", b"xaby"),
        filter_probe(b"specific-2", 1, b"c", b"ab"),
        filter_probe(b"specific-line", 2, b"c", b"xaby"),
        filter_probe(b"specific-commit", 1, b"d", b"xaby"),
        filter_probe(b"specific-miss", 1, b"c", b"zz"),
        // Exact ranges: `ab` at 11..13, inside `xaby` at 10..14 and not
        // inside `xaby` at 20..24.
        filter_probe_at(b"generic-at", 1, b"c", b"ab", 11),
        filter_probe_at(b"specific-around", 1, b"c", b"xaby", 10),
        filter_probe_at(b"specific-elsewhere", 1, b"c", b"xaby", 20),
        // Findings in decoded text: one encoded value at columns 5 to 9 and
        // another at columns 20 to 24.
        decoded_probe(b"generic-decoded", b"ab", 5),
        decoded_probe(b"specific-decoded", b"xaby", 5),
        decoded_probe(b"specific-other-value", b"xaby", 20),
    ]
}

/// A probe found in decoded text, with the location of an encoded value
/// that starts at column `column` of line 1.
fn decoded_probe(rule_id: &[u8], secret: &[u8], column: usize) -> Finding {
    Finding::builder()
        .rule_id(rule_id)
        .location(Location::new(1, 1, column, column + 4).unwrap())
        .commit(b"c")
        .match_text(secret)
        .secret(secret)
        .tags(["decoded:base64", "decode-depth:1"])
        .build()
        .unwrap()
}

fn assert_generic_filters_match_reference(findings: &[Finding]) {
    assert_eq!(
        filter_findings(&ReplacedBy::default(), findings.to_vec()),
        reference_filter_findings(findings.to_vec()),
        "{findings:?}",
    );
    let complete = reference_filter_findings(findings.to_vec());
    assert_eq!(
        filter_findings_cancellable(
            &ReplacedBy::default(),
            findings.to_vec(),
            ScanControl::unlimited()
        ),
        (complete.clone(), None),
        "{findings:?}",
    );
    let (index_polls, decided) = expected_filter_polls(findings);
    let total = decided.last().copied().unwrap_or(index_polls);
    let run = |limit: usize| {
        let polls = AtomicUsize::new(0);
        let cancel = || polls.fetch_add(1, Ordering::SeqCst) >= limit;
        let outcome = filter_findings_cancellable(
            &ReplacedBy::default(),
            findings.to_vec(),
            ScanControl::cancellable(&cancel),
        );
        (outcome, polls.load(Ordering::SeqCst))
    };
    for limit in (0..=total + 1).chain([usize::MAX]) {
        let ((filtered, termination), polls) = run(limit);
        if limit >= total {
            assert_eq!(
                termination,
                None,
                "limit {limit}, {} findings",
                findings.len()
            );
            assert_eq!(polls, total, "limit {limit}, {} findings", findings.len());
            assert_eq!(
                filtered,
                complete,
                "limit {limit}, {} findings",
                findings.len()
            );
            continue;
        }
        assert_eq!(
            termination,
            Some(ScanTermination::Cancelled),
            "limit {limit}, {} findings",
            findings.len()
        );
        // The poll numbered `limit` cancels, so it is the last one made.
        assert_eq!(
            polls,
            limit + 1,
            "limit {limit}, {} findings",
            findings.len()
        );
        let prefix = decided.iter().filter(|&&after| after <= limit).count();
        let expected = findings[..prefix]
            .iter()
            .zip(reference_include(findings, prefix))
            .filter(|(_, kept)| *kept)
            .map(|(finding, _)| finding.clone())
            .collect::<Vec<_>>();
        assert_eq!(
            filtered,
            expected,
            "limit {limit}, {} findings",
            findings.len()
        );
    }
}

/// Findings with exact secret ranges at and around `ab` at 11..13 of line 1.
fn exact_range_filter_prototypes() -> Vec<Finding> {
    vec![
        // Generic findings: `ab` at 11..13, `xaby` at 10..14 and an empty
        // secret at 12..12.
        filter_probe_at(b"generic-at", 1, b"c", b"ab", 11),
        filter_probe_at(b"generic-wide", 1, b"c", b"xaby", 10),
        filter_probe_at(b"generic-empty", 1, b"c", b"", 12),
        // Nested ranges that contain 11..13: 10..14 inside 9..15. Two rules
        // have the identical range 10..14, and one has 11..13 itself.
        filter_probe_at(b"specific-around", 1, b"c", b"xaby", 10),
        filter_probe_at(b"specific-twin", 1, b"c", b"xaby", 10),
        filter_probe_at(b"specific-outer", 1, b"c", b"wxabyz", 9),
        filter_probe_at(b"specific-same", 1, b"c", b"ab", 11),
        // An empty range at 12..12 contains only the empty generic range.
        filter_probe_at(b"specific-empty", 1, b"c", b"", 12),
        // 10..14 contains 11..13, but the bytes do not contain `ab`.
        filter_probe_at(b"specific-other-bytes", 1, b"c", b"zzzz", 10),
        // The bytes contain `ab`, but 9..12 and 12..15 only overlap 11..13.
        filter_probe_at(b"specific-left", 1, b"c", b"xab", 9),
        filter_probe_at(b"specific-right", 1, b"c", b"aby", 12),
        // 10..14 on another line and in another commit.
        filter_probe_at(b"specific-line", 2, b"c", b"xaby", 10),
        filter_probe_at(b"specific-commit", 1, b"d", b"xaby", 10),
        // No exact range, as a generic finding and as a candidate.
        filter_probe(b"generic-a", 1, b"c", b"ab"),
        filter_probe(b"specific-1", 1, b"c", b"xaby"),
    ]
}

/// Compares the filters with the reference on every list of up to three
/// prototypes, in every order, and on seeded lists of `longer` prototypes.
fn assert_prototype_lists_match_reference(prototypes: &[Finding], longer: usize) {
    assert_generic_filters_match_reference(&[]);
    for first in prototypes {
        assert_generic_filters_match_reference(std::slice::from_ref(first));
        for second in prototypes {
            assert_generic_filters_match_reference(&[first.clone(), second.clone()]);
            for third in prototypes {
                assert_generic_filters_match_reference(&[
                    first.clone(),
                    second.clone(),
                    third.clone(),
                ]);
            }
        }
    }
    // Deterministic longer lists exercise candidate order across repeated keys.
    let mut state = 0x2545_f491_u32;
    for _ in 0..32 {
        let list = (0..longer)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let choice = usize::try_from(state >> 24).unwrap() % prototypes.len();
                prototypes[choice].clone()
            })
            .collect::<Vec<_>>();
        assert_generic_filters_match_reference(&list);
    }
}

#[test]
fn generic_buckets_match_the_reference_quadratic_filter_exhaustively() {
    assert_prototype_lists_match_reference(&generic_filter_prototypes(), 6);
}

#[test]
fn generic_range_candidates_match_the_reference_quadratic_filter_exhaustively() {
    // A list of three puts a container before the generic finding, after it
    // or on both sides. The longer lists hold several containers at once.
    assert_prototype_lists_match_reference(&exact_range_filter_prototypes(), 12);
}

/// Runs the cancellable filter with a signal that never cancels, and returns
/// the retained findings and the number of polls.
fn filter_counting_polls(findings: &[Finding]) -> (Vec<Finding>, usize) {
    let polls = AtomicUsize::new(0);
    let count = || {
        polls.fetch_add(1, Ordering::SeqCst);
        false
    };
    let (filtered, termination) = filter_findings_cancellable(
        &ReplacedBy::default(),
        findings.to_vec(),
        ScanControl::cancellable(&count),
    );
    assert_eq!(termination, None);
    (filtered, polls.load(Ordering::SeqCst))
}

fn rule_ids(findings: &[Finding]) -> Vec<String> {
    findings
        .iter()
        .map(|finding| String::from_utf8(finding.rule_id().as_bytes().to_vec()).unwrap())
        .collect()
}

#[test]
fn generic_filter_matches_the_reference_on_seeded_overlapping_ranges() {
    // A secret with an exact range is that part of this line, so its bytes
    // contain the bytes of every range inside it. The line repeats, so the
    // same bytes are also at other places.
    const LINE: &[u8] = b"abcabcabcabcabca";
    const RULES: [&[u8]; 6] = [
        b"generic-a",
        b"GENERIC-b",
        b"specific-a",
        b"specific-b",
        b"specific-c",
        b"specific-d",
    ];
    let mut state = 0x6a09_e667_u32;
    let mut below = |bound: usize| {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        usize::try_from(state >> 16).unwrap() % bound
    };
    for _ in 0..48 {
        let length = below(33);
        let findings = (0..length)
            .map(|_| {
                let rule = RULES[below(RULES.len())];
                // One finding in eight is on another line, and one in eight
                // in another commit.
                let line = if below(8) == 0 { 2 } else { 1 };
                let commit: &[u8] = if below(8) == 0 { b"d" } else { b"c" };
                // Ranges from 0..0 to 0..16 overlap, nest and repeat.
                let start = below(LINE.len() + 1);
                let end = start + below(LINE.len() - start + 1);
                // One secret in eight has other bytes than its range.
                let filler = vec![b'z'; end - start];
                let secret = if below(8) == 0 {
                    filler.as_slice()
                } else {
                    &LINE[start..end]
                };
                // One finding in eight has no exact range.
                if below(8) == 0 {
                    filter_probe(rule, line, commit, secret)
                } else {
                    filter_probe_at(rule, line, commit, secret, start)
                }
            })
            .collect::<Vec<_>>();
        assert_generic_filters_match_reference(&findings);
    }
}

#[test]
fn generic_candidates_are_the_containing_ranges_in_start_then_list_order() {
    // Ranges within 0..=8, from the seeded generator.
    let mut state = 0xbb67_ae85_u32;
    let mut below = |bound: usize| {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        usize::try_from(state >> 16).unwrap() % bound
    };
    let probe = |rule: &[u8], start: usize, end: usize| {
        filter_probe_at(rule, 1, b"c", &vec![b'a'; end - start], start)
    };
    // Every bucket size from 0 to 40 crosses each tree size up to 64 leaves.
    for specifics in 0..=40 {
        let mut findings = (0..specifics)
            .map(|_| {
                let start = below(9);
                probe(b"specific", start, start + below(9 - start))
            })
            .collect::<Vec<_>>();
        // One generic finding for every range within 0..=8.
        let first_generic = findings.len();
        for start in 0..=8 {
            for end in start..=8 {
                findings.push(probe(b"generic", start, end));
            }
        }
        let suppression = GenericSuppression::new(&findings);
        for (index, generic) in findings.iter().enumerate().skip(first_generic) {
            let generic = generic.secret_range().exact().unwrap();
            let mut expected = findings[..first_generic]
                .iter()
                .enumerate()
                .filter_map(|(index, specific)| {
                    let specific = specific.secret_range().exact().unwrap();
                    (specific.start() <= generic.start() && generic.end() <= specific.end())
                        .then_some((specific.start(), index))
                })
                .collect::<Vec<_>>();
            expected.sort_unstable();
            assert_eq!(
                suppression.candidates(index).collect::<Vec<_>>(),
                expected.iter().map(|&(_, index)| index).collect::<Vec<_>>(),
                "{specifics} specific findings, generic range {generic:?}",
            );
        }
    }
}

#[test]
fn generic_filter_polls_before_each_comparison_and_stops_work_on_cancellation() {
    let mut unranged = vec![
        filter_probe(b"plain", 1, b"", b"p"),
        filter_probe(b"generic", 7, b"same", b"absent"),
    ];
    unranged.extend((0..32).map(|_| filter_probe(b"specific", 7, b"same", b"other")));
    // The same list with exact ranges: `absent` at 10..16, and 32 specific
    // findings at 8..18 that contain that range and not its bytes.
    let mut ranged = vec![
        filter_probe(b"plain", 1, b"", b"p"),
        filter_probe_at(b"generic", 7, b"same", b"absent", 10),
    ];
    ranged.extend((0..32).map(|_| filter_probe_at(b"specific", 7, b"same", b"otherother", 8)));

    // Polls 0 to 67 classify and index the 34 findings, 68 and 69 enter
    // the plain and generic findings, and 70 onward precede comparisons.
    let first_comparison = 2 * unranged.len() + 2;
    assert_eq!(first_comparison, 70);
    for (findings, cancel_at) in [unranged, ranged]
        .iter()
        .flat_map(|findings| (0..first_comparison + 8).map(move |cancel_at| (findings, cancel_at)))
    {
        let polls = AtomicUsize::new(0);
        let comparisons = AtomicUsize::new(0);
        let cancel = || {
            let poll = polls.fetch_add(1, Ordering::SeqCst);
            // Each comparison poll must precede its comparison, including
            // the poll that cancels. No candidate may be compared in advance.
            assert_eq!(
                comparisons.load(Ordering::SeqCst),
                poll.saturating_sub(first_comparison)
            );
            poll == cancel_at
        };
        let (filtered, termination) = filter_findings_with_cancellation(
            &ReplacedBy::default(),
            findings.clone(),
            ScanControl::cancellable(&cancel),
            |finding, other| {
                comparisons.fetch_add(1, Ordering::SeqCst);
                suppresses_generic_finding(finding, other)
            },
        );
        assert_eq!(termination, Some(ScanTermination::Cancelled));
        assert_eq!(polls.load(Ordering::SeqCst), cancel_at + 1);
        assert_eq!(
            comparisons.load(Ordering::SeqCst),
            cancel_at.saturating_sub(first_comparison)
        );
        if cancel_at <= first_comparison - 2 {
            assert!(filtered.is_empty());
        } else {
            assert_eq!(filtered.len(), 1);
            assert_eq!(filtered[0].rule_id().as_bytes(), b"plain");
        }
    }
}

#[test]
fn cancellable_generic_filter_polls_grow_linearly_and_match_the_plain_filter() {
    // `lines` lines, each with one generic finding, one specific finding
    // that contains its secret, and one plain finding that does not, in
    // the rule-grouped order a scan produces.
    let findings = |lines: usize| {
        let mut findings = Vec::new();
        for (rule, secret) in [
            (b"generic-a".as_slice(), b"ab".as_slice()),
            (b"specific", b"xaby"),
            (b"plain", b"zz"),
        ] {
            findings.extend((1..=lines).map(|line| filter_probe(rule, line, b"c", secret)));
        }
        findings
    };
    for lines in [64, 128] {
        let findings = findings(lines);
        let polls = AtomicUsize::new(0);
        let count = || {
            polls.fetch_add(1, Ordering::SeqCst);
            false
        };
        let (filtered, termination) = filter_findings_cancellable(
            &ReplacedBy::default(),
            findings.clone(),
            ScanControl::cancellable(&count),
        );
        assert_eq!(termination, None);
        assert_eq!(filtered, filter_findings(&ReplacedBy::default(), findings));
        assert_eq!(filtered.len(), 2 * lines);
        // 3 * lines findings: two index polls and one outer poll each,
        // plus one comparison per generic finding, whose bucket starts
        // with its suppressor. A full-list search would instead compare
        // each generic finding with every finding before its suppressor.
        assert_eq!(polls.load(Ordering::SeqCst), 10 * lines, "{lines} lines");
    }
}

/// `count` occurrences on line 1: occurrence `n` has `xaby` at `10n..10n + 4`
/// for the specific rule and `ab` inside it, at `10n + 1..10n + 3`, for the
/// generic rule. The findings are in the rule-grouped order a scan produces,
/// generic rule first.
fn occurrences_on_one_line(count: usize) -> Vec<Finding> {
    let generic = (0..count).map(|n| filter_probe_at(b"generic-a", 1, b"c", b"ab", 10 * n + 1));
    let specific = (0..count).map(|n| filter_probe_at(b"specific", 1, b"c", b"xaby", 10 * n));
    generic.chain(specific).collect()
}

#[test]
fn generic_filter_polls_grow_linearly_with_occurrences_on_one_line() {
    for count in [64, 128] {
        let findings = occurrences_on_one_line(count);
        let (filtered, polls) = filter_counting_polls(&findings);
        // Each generic finding is inside the specific finding of its own
        // occurrence, so the specific findings remain.
        assert_eq!(filtered, findings[count..]);
        assert_eq!(
            filtered,
            filter_findings(&ReplacedBy::default(), findings.clone())
        );
        assert_eq!(filtered, reference_filter_findings(findings));
        // 2 * count findings: two index polls and one outer poll each, plus
        // one comparison per generic finding, with the only specific
        // finding whose range contains its range. Comparing each generic
        // finding with every specific finding on the line, up to its own,
        // would instead take count * (count + 1) / 2 comparisons.
        assert_eq!(polls, 7 * count, "{count} occurrences");
    }
}

#[test]
fn generic_filter_compares_one_container_when_one_finding_covers_the_line() {
    for count in [64, 128] {
        // One more specific finding covers the whole line, so each generic
        // finding has two containers: this one and the specific finding of
        // its own occurrence. The one that comes first in the list
        // suppresses the generic finding, so the other is not compared:
        // 2 * count + 1 findings with three polls each, plus one comparison
        // per generic finding.
        let whole_line =
            filter_probe_at(b"specific-long", 1, b"c", &b"xaby      ".repeat(count), 0);
        let occurrences = occurrences_on_one_line(count);
        let expected_polls = 3 * (2 * count + 1) + count;

        // The long finding is last, so each generic finding is compared
        // with the specific finding of its own occurrence.
        let mut findings = occurrences.clone();
        findings.push(whole_line.clone());
        let (filtered, polls) = filter_counting_polls(&findings);
        assert_eq!(filtered, findings[count..]);
        assert_eq!(
            filtered,
            filter_findings(&ReplacedBy::default(), findings.clone())
        );
        assert_eq!(filtered, reference_filter_findings(findings));
        assert_eq!(polls, expected_polls, "{count} occurrences");

        // The long finding is first, so each generic finding is compared
        // with it.
        let mut findings = vec![whole_line];
        findings.extend(occurrences);
        let (filtered, polls) = filter_counting_polls(&findings);
        assert_eq!(filtered, [&findings[..1], &findings[count + 1..]].concat());
        assert_eq!(
            filtered,
            filter_findings(&ReplacedBy::default(), findings.clone())
        );
        assert_eq!(filtered, reference_filter_findings(findings));
        assert_eq!(polls, expected_polls, "{count} occurrences");
    }
}

#[test]
fn generic_filter_compares_one_of_many_containers_with_the_same_range() {
    const RULES: usize = 20;
    for count in [64, 128] {
        // `ab` at `10n + 1..10n + 3` for the generic rule, as in
        // `occurrences_on_one_line`, and twenty specific rules that each
        // report the whole line, 0..10 * count.
        let generic = (0..count)
            .map(|n| filter_probe_at(b"generic-a", 1, b"c", b"ab", 10 * n + 1))
            .collect::<Vec<_>>();
        let line = b"xaby      ".repeat(count);
        let whole_line = (0..RULES)
            .map(|rule| {
                filter_probe_at(format!("specific-{rule:02}").as_bytes(), 1, b"c", &line, 0)
            })
            .collect::<Vec<_>>();
        // The specific findings come after the generic findings, and then
        // before them.
        for findings in [
            [generic.as_slice(), &whole_line].concat(),
            [whole_line.as_slice(), &generic].concat(),
        ] {
            let (filtered, polls) = filter_counting_polls(&findings);
            // Every generic finding is inside every specific finding.
            assert_eq!(filtered, whole_line);
            assert_eq!(
                filtered,
                filter_findings(&ReplacedBy::default(), findings.clone())
            );
            assert_eq!(filtered, reference_filter_findings(findings));
            // count + 20 findings: two index polls and one outer poll each.
            // Each generic finding has twenty containers. The first of them
            // in the list suppresses it, so the other nineteen are not
            // compared: one comparison per generic finding.
            assert_eq!(polls, 3 * (count + RULES) + count, "{count} occurrences");
        }
    }
}

#[test]
fn generic_suppression_outcomes_and_poll_counts_are_explicit() {
    // Findings, retained rule IDs, and polls with a counting signal.
    type Case = (Vec<Finding>, Vec<&'static [u8]>, usize);

    let generic = || filter_probe(b"generic-a", 7, b"same", b"abc");
    let specific = || filter_probe(b"specific", 7, b"same", b"xxabcxx");
    let other_line = || filter_probe(b"specific", 8, b"same", b"xxabcxx");
    let other_commit = || filter_probe(b"specific", 7, b"other", b"xxabcxx");
    let another_generic = || filter_probe(b"GENERIC-b", 7, b"same", b"xxabcxx");
    let empty_secret = || filter_probe(b"generic-empty", 7, b"same", b"");

    let ids = |findings: &[Finding]| {
        findings
            .iter()
            .map(|finding| finding.rule_id().as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    // Each case first spends 2 polls per finding on the index (classify,
    // then bucket), because each contains a generic finding.
    let cases: Vec<Case> = vec![
        // Suppressor after the generic finding: 4 index + 1 outer
        // + 1 compared + 1 outer.
        (vec![generic(), specific()], vec![b"specific".as_slice()], 7),
        // Suppressor before the generic finding: 4 index + 1 outer
        // + 1 outer + 1 compared.
        (vec![specific(), generic()], vec![b"specific".as_slice()], 7),
        // No suppressor on the same line and commit: the bucket is empty,
        // so 6 index + 3 outer and nothing is compared.
        (
            vec![generic(), other_line(), other_commit()],
            vec![
                b"generic-a".as_slice(),
                b"specific".as_slice(),
                b"specific".as_slice(),
            ],
            9,
        ),
        // Generic findings do not suppress each other, by either
        // direction, and are never bucket candidates: 4 index + 2 outer.
        (
            vec![generic(), another_generic()],
            vec![b"generic-a".as_slice(), b"GENERIC-b".as_slice()],
            6,
        ),
        // An empty generic secret is contained in every other secret:
        // 4 index + 1 outer + 1 compared + 1 outer.
        (
            vec![empty_secret(), specific()],
            vec![b"specific".as_slice()],
            7,
        ),
    ];
    for (findings, retained, expected_polls) in cases {
        let polls = AtomicUsize::new(0);
        let count = || {
            polls.fetch_add(1, Ordering::SeqCst);
            false
        };
        let (filtered, termination) = filter_findings_cancellable(
            &ReplacedBy::default(),
            findings.clone(),
            ScanControl::cancellable(&count),
        );
        assert_eq!(termination, None);
        assert_eq!(polls.load(Ordering::SeqCst), expected_polls, "{findings:?}");
        assert_eq!(ids(&filtered), retained, "{findings:?}");
        assert_eq!(
            ids(&filter_findings(&ReplacedBy::default(), findings)),
            retained
        );
    }

    // Polls are numbered from zero: 0 through 5 classify and index the
    // three findings, 6 and 7 are the outer checks for the first two
    // findings, 8 compares the generic finding with its only bucket
    // candidate, and 9 is the outer check for the last finding.
    let findings = vec![filter_probe(b"plain", 1, b"", b"p"), generic(), specific()];
    let plain = vec![b"plain".to_vec()];
    for (limit, expected) in [
        (0, Vec::new()),
        (3, Vec::new()),
        (5, Vec::new()),
        (6, Vec::new()),
        (7, plain.clone()),
        (8, plain.clone()),
        // The generic finding is decided as suppressed, but the specific
        // finding is not yet decided, so it is outside the returned prefix.
        // The generic finding is put back, so its secret is still reported.
        (9, vec![b"plain".to_vec(), b"generic-a".to_vec()]),
    ] {
        let polls = AtomicUsize::new(0);
        let cancel = || polls.fetch_add(1, Ordering::SeqCst) >= limit;
        let (filtered, termination) = filter_findings_cancellable(
            &ReplacedBy::default(),
            findings.clone(),
            ScanControl::cancellable(&cancel),
        );
        assert_eq!(
            termination,
            Some(ScanTermination::Cancelled),
            "limit {limit}"
        );
        assert_eq!(ids(&filtered), expected, "limit {limit}");
    }
    let polls = AtomicUsize::new(0);
    let cancel = || polls.fetch_add(1, Ordering::SeqCst) >= 10;
    let (filtered, termination) = filter_findings_cancellable(
        &ReplacedBy::default(),
        findings,
        ScanControl::cancellable(&cancel),
    );
    assert_eq!(termination, None);
    assert_eq!(ids(&filtered), [b"plain".to_vec(), b"specific".to_vec()]);
}

#[test]
fn generic_suppression_compares_exact_ranges() {
    let generic = || filter_probe(b"generic-a", 7, b"same", b"abc");
    let specific = || filter_probe(b"specific", 7, b"same", b"xxabcxx");
    let generic_at = |start| filter_probe_at(b"generic-a", 7, b"same", b"abc", start);
    let specific_at = |start| filter_probe_at(b"specific", 7, b"same", b"xxabcxx", start);
    let both: &[&[u8]] = &[b"generic-a", b"specific"];
    for (findings, retained) in [
        // `abc` at 12..15 is inside `xxabcxx` at 10..17.
        (
            vec![generic_at(12), specific_at(10)],
            &[b"specific".as_slice()][..],
        ),
        // The same bytes at 30..33, outside 10..17.
        (vec![generic_at(30), specific_at(10)], both),
        // A range that ends one byte past the specific range.
        (vec![generic_at(15), specific_at(10)], both),
        // A finding with an exact range and one without are at different
        // places, in either role.
        (vec![generic_at(12), specific()], both),
        (vec![generic(), specific_at(10)], both),
        // Two findings in decoded text: from the same encoded value, and
        // from two values on one line.
        (
            vec![
                decoded_probe(b"generic-a", b"abc", 5),
                decoded_probe(b"specific", b"xxabcxx", 5),
            ],
            &[b"specific".as_slice()][..],
        ),
        (
            vec![
                decoded_probe(b"generic-a", b"abc", 5),
                decoded_probe(b"specific", b"xxabcxx", 20),
            ],
            both,
        ),
    ] {
        // A signal that never cancels takes the polling path.
        let never = || false;
        let (cancellable, termination) = filter_findings_cancellable(
            &ReplacedBy::default(),
            findings.clone(),
            ScanControl::cancellable(&never),
        );
        assert_eq!(termination, None);
        for filtered in [
            filter_findings(&ReplacedBy::default(), findings.clone()),
            cancellable,
        ] {
            let ids = filtered
                .iter()
                .map(|finding| finding.rule_id().as_bytes())
                .collect::<Vec<_>>();
            assert_eq!(ids, retained, "{findings:?}");
        }
    }
}

#[test]
fn generic_suppression_with_exact_ranges_compares_only_containing_ranges() {
    // Findings, retained rule IDs, and polls with a counting signal.
    type Case = (Vec<Finding>, Vec<&'static str>, usize);

    // On line 7, `abc` at 12..15 is inside `xxabcxx` at 10..17, which is
    // inside `wxxabcxxy` at 9..18.
    let generic = || filter_probe_at(b"generic-a", 7, b"same", b"abc", 12);
    let inner = || filter_probe_at(b"inner", 7, b"same", b"xxabcxx", 10);
    let outer = || filter_probe_at(b"outer", 7, b"same", b"wxxabcxxy", 9);
    // The same bytes at 30..37, and without an exact range.
    let elsewhere = || filter_probe_at(b"elsewhere", 7, b"same", b"xxabcxx", 30);
    let unranged = || filter_probe(b"unranged", 7, b"same", b"xxabcxx");
    // 10..17 and 9..18 contain 12..15, but these bytes do not contain `abc`.
    let other_bytes = || filter_probe_at(b"other-bytes", 7, b"same", b"zzzzzzz", 10);
    let outer_other_bytes = || filter_probe_at(b"outer-other-bytes", 7, b"same", b"zzzzzzzzz", 9);

    // Each case spends 3 polls per finding: 2 on the index (classify, then
    // bucket), because each contains a generic finding, and 1 outer poll.
    let cases: Vec<Case> = vec![
        // The finding elsewhere on the line and the one without a range do
        // not contain the generic range: 9 polls and nothing is compared.
        (
            vec![generic(), elsewhere(), unranged()],
            vec!["generic-a", "elsewhere", "unranged"],
            9,
        ),
        // Only `inner` contains the generic range: 12 + 1 compared.
        (
            vec![generic(), elsewhere(), unranged(), inner()],
            vec!["elsewhere", "unranged", "inner"],
            13,
        ),
        // Both containers suppress the generic finding. `inner` is first in
        // the list, so `outer` is not compared, though it starts first:
        // 9 + 1 compared.
        (
            vec![generic(), inner(), outer()],
            vec!["inner", "outer"],
            10,
        ),
        // `outer` is first in the list, so `inner` is not compared:
        // 9 + 1 compared.
        (
            vec![outer(), generic(), inner()],
            vec!["outer", "inner"],
            10,
        ),
        // `inner` is first in the list, so `outer` is not compared, though
        // it starts first: 9 + 1 compared.
        (
            vec![inner(), generic(), outer()],
            vec!["inner", "outer"],
            10,
        ),
        // A container with other bytes is compared and does not suppress:
        // 6 + 1 compared.
        (
            vec![generic(), other_bytes()],
            vec!["generic-a", "other-bytes"],
            7,
        ),
        // The first container in the list does not suppress the generic
        // finding, so `inner` is compared too: 9 + 2 compared.
        (
            vec![other_bytes(), generic(), inner()],
            vec!["other-bytes", "inner"],
            11,
        ),
        // The container with other bytes starts first but comes after
        // `inner` in the list, so it is not compared: 9 + 1 compared.
        (
            vec![generic(), inner(), outer_other_bytes()],
            vec!["inner", "outer-other-bytes"],
            10,
        ),
    ];
    for (findings, retained, expected_polls) in cases {
        let (filtered, polls) = filter_counting_polls(&findings);
        assert_eq!(polls, expected_polls, "{findings:?}");
        assert_eq!(rule_ids(&filtered), retained, "{findings:?}");
        assert_eq!(
            rule_ids(&filter_findings(&ReplacedBy::default(), findings)),
            retained
        );
    }

    // Polls are numbered from zero: 0 through 5 classify and index the
    // three findings, 6 is the outer check for the generic finding, 7
    // compares it with `inner`, which is first in the list and suppresses
    // it, and 8 and 9 are the outer checks for `inner` and `outer`.
    let findings = vec![generic(), inner(), outer()];
    for (limit, expected) in [
        // The generic finding is not decided before its comparison.
        (7, Vec::new()),
        // Only the generic finding is decided. `inner` is outside the
        // returned prefix, so the generic finding is put back.
        (8, vec!["generic-a"]),
        // `inner` is decided too, so the generic finding stays removed.
        (9, vec!["inner"]),
    ] {
        assert_eq!(
            rule_ids_when_cancelled_at(&findings, limit),
            expected,
            "limit {limit}"
        );
    }
}

/// Runs the cancellable filter with a signal that cancels at the poll
/// numbered `limit`, from zero, and returns the retained rule IDs.
fn rule_ids_when_cancelled_at(findings: &[Finding], limit: usize) -> Vec<String> {
    let polls = AtomicUsize::new(0);
    let cancel = || polls.fetch_add(1, Ordering::SeqCst) >= limit;
    let (filtered, termination) = filter_findings_cancellable(
        &ReplacedBy::default(),
        findings.to_vec(),
        ScanControl::cancellable(&cancel),
    );
    assert_eq!(
        termination,
        Some(ScanTermination::Cancelled),
        "limit {limit}"
    );
    rule_ids(&filtered)
}

#[test]
fn generic_filter_compares_containers_in_list_order_up_to_the_first_suppressor() {
    // On line 7, `abc` at 12..15 is inside 10..17, which is inside 9..18.
    // The bytes of `inner` and `outer` contain `abc`. The other two
    // findings have the same ranges and other bytes.
    let generic = filter_probe_at(b"generic-a", 7, b"same", b"abc", 12);
    let inner = filter_probe_at(b"inner", 7, b"same", b"xxabcxx", 10);
    let outer = filter_probe_at(b"outer", 7, b"same", b"wxxabcxxy", 9);
    let inner_other = filter_probe_at(b"inner-other", 7, b"same", b"zzzzzzz", 10);
    let outer_other = filter_probe_at(b"outer-other", 7, b"same", b"zzzzzzzzz", 9);

    // All four contain the generic range. The first of them in the list
    // does not suppress the generic finding, and the second does. The two
    // that start at 9 are first in range order and last in the list.
    let findings = vec![
        generic.clone(),
        inner_other.clone(),
        inner.clone(),
        outer_other.clone(),
        outer.clone(),
    ];
    let mut compared = Vec::new();
    let never = || false;
    let (filtered, termination) = filter_findings_with_cancellation(
        &ReplacedBy::default(),
        findings.clone(),
        ScanControl::cancellable(&never),
        |finding, other| {
            compared.push(other.rule_id().as_bytes().to_vec());
            suppresses_generic_finding(finding, other)
        },
    );
    assert_eq!(termination, None);
    assert_eq!(compared, [b"inner-other".to_vec(), b"inner".to_vec()]);
    assert_eq!(
        rule_ids(&filtered),
        ["inner-other", "inner", "outer-other", "outer"]
    );
    // 5 findings with three polls each, plus the two comparisons.
    assert_eq!(filter_counting_polls(&findings).1, 17);
    // Complete and cancelled at every poll.
    assert_generic_filters_match_reference(&findings);

    // Polls are numbered from zero: 0 through 9 classify and index the
    // five findings, 10 is the outer check for the generic finding, 11
    // compares it with `inner_other`, 12 compares it with `inner`, and 13
    // through 16 are the outer checks for the four containers.
    for (limit, expected) in [
        // The generic finding is not decided before its second comparison.
        (12, Vec::new()),
        // `inner` is outside the returned prefix, so the generic finding is
        // put back.
        (13, vec!["generic-a"]),
        (14, vec!["generic-a", "inner-other"]),
        // `inner` is in the returned prefix, so the generic finding stays
        // removed.
        (15, vec!["inner-other", "inner"]),
        (16, vec!["inner-other", "inner", "outer-other"]),
    ] {
        assert_eq!(
            rule_ids_when_cancelled_at(&findings, limit),
            expected,
            "limit {limit}"
        );
    }

    // The same with the generic finding after the container that does not
    // suppress it, after every container, and with only later suppressors.
    for findings in [
        vec![inner_other.clone(), generic.clone(), inner.clone()],
        vec![
            outer_other.clone(),
            inner_other.clone(),
            outer.clone(),
            inner.clone(),
            generic.clone(),
        ],
        vec![inner_other, generic, outer_other, outer, inner],
    ] {
        assert_generic_filters_match_reference(&findings);
    }
}

#[test]
fn a_cancelled_filter_keeps_a_generic_finding_whose_suppressor_is_not_returned() {
    // The generic secret at 12..15 is inside the specific secret at 10..17.
    let generic = filter_probe_at(b"generic-a", 7, b"same", b"abc", 12);
    let specific = filter_probe_at(b"specific", 7, b"same", b"xxabcxx", 10);
    let run = |findings: Vec<Finding>, limit: usize| {
        let polls = AtomicUsize::new(0);
        let cancel = || polls.fetch_add(1, Ordering::SeqCst) >= limit;
        let (filtered, termination) = filter_findings_cancellable(
            &ReplacedBy::default(),
            findings,
            ScanControl::cancellable(&cancel),
        );
        assert_eq!(termination, Some(ScanTermination::Cancelled));
        filtered
            .iter()
            .map(|finding| finding.rule_id().as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    // Polls 0 to 3 build the index, 4 enters the generic finding, 5
    // compares it with the specific finding and 6 enters the specific
    // finding. Cancelling at 6 decides only the generic finding, which is
    // put back because its suppressor is not returned.
    assert_eq!(
        run(vec![generic.clone(), specific.clone()], 6),
        [b"generic-a".to_vec()]
    );
    // When the suppressor comes first, it is decided before the generic
    // finding, so a prefix that holds the generic finding holds it too.
    // Cancelling at 6, before the comparison, decides only the specific
    // finding.
    assert_eq!(
        run(vec![specific.clone(), generic.clone()], 6),
        [b"specific".to_vec()]
    );
    // Without cancellation the generic finding is suppressed.
    assert_eq!(
        filter_findings(&ReplacedBy::default(), vec![generic, specific])
            .iter()
            .map(|finding| finding.rule_id().as_bytes().to_vec())
            .collect::<Vec<_>>(),
        [b"specific".to_vec()]
    );
}

#[test]
fn private_filter_replays_the_composite_corpus() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/composite-corpus");
    let requests = json_lines(&corpus.join("requests-v1.jsonl"))
        .into_iter()
        .filter(|value| string(value, "operation") == "filter_probe")
        .collect::<Vec<_>>();
    let responses = json_lines(&corpus.join("outcomes-v1.jsonl"))
        .into_iter()
        .map(|value| (string(&value, "id").to_owned(), value))
        .collect::<BTreeMap<_, _>>();
    assert!(!requests.is_empty());
    for request in requests {
        let id = string(&request, "id");
        let response = responses.get(id).unwrap_or_else(|| panic!("missing {id}"));
        let inputs = request["filter_inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(finding_from_json)
            .collect();
        // No filter probe redacts; a scan redacts after the filter.
        assert_eq!(request["redact_percent"].as_u64(), Some(0), "{id}");
        let actual = filter_findings(&ReplacedBy::default(), inputs);
        let expected = response["findings"].as_array().unwrap();
        assert_eq!(actual.len(), expected.len(), "{id}");
        for (finding, value) in actual.iter().zip(expected) {
            assert_finding_matches_json(finding, value);
        }
    }
}

fn finding_from_json(value: &Value) -> Finding {
    let mut builder = Finding::builder()
        .rule_id(string(value, "rule_id"))
        .description(decode(string(value, "description_base64")))
        .location(
            Location::new(
                integer(value, "start_line"),
                integer(value, "end_line"),
                integer(value, "start_column"),
                integer(value, "end_column"),
            )
            .unwrap(),
        )
        .line(decode(string(value, "line_base64")))
        .match_text(decode(string(value, "match_base64")))
        .secret(decode(string(value, "secret_base64")))
        .file(decode(string(value, "file_base64")))
        .symlink_file(decode(string(value, "symlink_file_base64")))
        .commit(decode(string(value, "commit_base64")))
        .link(decode(string(value, "link_base64")))
        .entropy(f32::from_bits(
            u32::try_from(value["entropy_bits"].as_u64().unwrap()).unwrap(),
        ))
        .author(decode(string(value, "author_base64")))
        .email(decode(string(value, "email_base64")))
        .date(decode(string(value, "date_base64")))
        .message(decode(string(value, "message_base64")))
        .tags(
            value["tags_base64"]
                .as_array()
                .unwrap()
                .iter()
                .map(|tag| decode(tag.as_str().unwrap())),
        )
        .fingerprint(decode(string(value, "fingerprint_base64")));
    if let Some(required_findings) = value["required_findings"].as_array() {
        builder = builder.required_findings(required_findings.iter().map(|required| {
            RequiredFinding::builder()
                .rule_id(string(required, "rule_id"))
                .location(
                    Location::new(
                        integer(required, "start_line"),
                        integer(required, "end_line"),
                        integer(required, "start_column"),
                        integer(required, "end_column"),
                    )
                    .unwrap(),
                )
                .line(decode(string(required, "line_base64")))
                .match_text(decode(string(required, "match_base64")))
                .secret(decode(string(required, "secret_base64")))
                .build()
                .unwrap()
        }));
    }
    builder.build().unwrap()
}

fn assert_finding_matches_json(finding: &Finding, value: &Value) {
    assert_eq!(
        finding.rule_id().as_bytes(),
        string(value, "rule_id").as_bytes()
    );
    for (actual, key) in [
        (finding.description().as_bytes(), "description_base64"),
        (finding.line().as_bytes(), "line_base64"),
        (finding.match_text().as_bytes(), "match_base64"),
        (finding.secret().as_bytes(), "secret_base64"),
        (finding.file().as_bytes(), "file_base64"),
        (finding.symlink_file().as_bytes(), "symlink_file_base64"),
        (finding.commit().as_bytes(), "commit_base64"),
        (finding.link().as_bytes(), "link_base64"),
        (finding.author().as_bytes(), "author_base64"),
        (finding.email().as_bytes(), "email_base64"),
        (finding.date().as_bytes(), "date_base64"),
        (finding.message().as_bytes(), "message_base64"),
        (finding.fingerprint().as_bytes(), "fingerprint_base64"),
    ] {
        assert_eq!(actual, decode(string(value, key)));
    }
    assert_eq!(
        finding.location().start_line(),
        integer(value, "start_line")
    );
    assert_eq!(finding.location().end_line(), integer(value, "end_line"));
    assert_eq!(
        finding.location().start_column(),
        integer(value, "start_column")
    );
    assert_eq!(
        finding.location().end_column(),
        integer(value, "end_column")
    );
    assert_eq!(
        finding.entropy().to_bits(),
        u32::try_from(value["entropy_bits"].as_u64().unwrap()).unwrap()
    );
    assert_eq!(
        finding
            .tags()
            .iter()
            .map(crate::model::ByteText::as_bytes)
            .collect::<Vec<_>>(),
        value["tags_base64"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tag| decode(tag.as_str().unwrap()))
            .collect::<Vec<_>>()
    );
    assert!(finding.fragment().is_none());
    let expected_required = value["required_findings"].as_array().unwrap();
    assert_eq!(finding.required_findings().len(), expected_required.len());
    for (required, expected) in finding.required_findings().iter().zip(expected_required) {
        assert_eq!(
            required.rule_id().as_bytes(),
            string(expected, "rule_id").as_bytes()
        );
        assert_eq!(
            required.location().start_line(),
            integer(expected, "start_line")
        );
        assert_eq!(
            required.location().end_line(),
            integer(expected, "end_line")
        );
        assert_eq!(
            required.location().start_column(),
            integer(expected, "start_column")
        );
        assert_eq!(
            required.location().end_column(),
            integer(expected, "end_column")
        );
        for (actual, key) in [
            (required.line().as_bytes(), "line_base64"),
            (required.match_text().as_bytes(), "match_base64"),
            (required.secret().as_bytes(), "secret_base64"),
        ] {
            assert_eq!(actual, decode(string(expected, key)));
        }
    }
}

fn json_lines(path: &std::path::Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn string<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn integer(value: &Value, key: &str) -> usize {
    usize::try_from(value[key].as_i64().unwrap()).unwrap()
}

fn decode(encoded: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap()
}

/// A finding of `rule_id` with `secret` at an exact range in one file.
fn overlap_probe(rule_id: &[u8], secret: &[u8], start: usize) -> Finding {
    Finding::builder()
        .rule_id(rule_id)
        .location(Location::new(1, 1, 1, 1).unwrap())
        .file("same.txt")
        .commit("c")
        .match_text(secret)
        .secret(secret)
        .secret_range(FindingRange::Exact(
            ByteRange::from_start_len(start, secret.len()).unwrap(),
        ))
        .build()
        .unwrap()
}

fn overlap_replacements() -> ReplacedBy {
    ReplacedBy {
        keepers: [(
            b"a-drop".as_slice().into(),
            [b"b-keep".as_slice().into()].into(),
        )]
        .into(),
        kept: [b"b-keep".as_slice().into()].into(),
    }
}

#[test]
fn overlap_filter_drops_only_a_finding_whose_keeper_reports_the_same_place() {
    let replaced = overlap_replacements();
    let findings = vec![
        overlap_probe(b"a-drop", b"tok", 4),
        overlap_probe(b"a-drop", b"tok", 9),
        overlap_probe(b"b-keep", b"tok", 4),
    ];
    let ids = |findings: &[Finding]| {
        findings
            .iter()
            .map(|finding| {
                (
                    finding.rule_id().as_bytes().to_vec(),
                    finding.secret_range(),
                )
            })
            .collect::<Vec<_>>()
    };
    let expected = ids(&[findings[1].clone(), findings[2].clone()]);
    assert_eq!(ids(&filter_findings(&replaced, findings.clone())), expected);
    let (filtered, termination) =
        filter_findings_cancellable(&replaced, findings, ScanControl::cancellable(&|| false));
    assert_eq!(termination, None);
    assert_eq!(ids(&filtered), expected);
}

#[test]
fn cancelled_overlap_filter_keeps_a_replaced_finding_whose_keeper_is_cut_off() {
    // Rule-grouped order puts the dropped finding before its keeper.
    let findings = vec![
        overlap_probe(b"a-drop", b"tok", 4),
        overlap_probe(b"b-keep", b"tok", 4),
    ];
    let mut seen_prefix_with_drop = false;
    for allowed in 0..16 {
        let polls = AtomicUsize::new(0);
        let cancel = || polls.fetch_add(1, Ordering::SeqCst) >= allowed;
        let (filtered, termination) = filter_findings_cancellable(
            &overlap_replacements(),
            findings.clone(),
            ScanControl::cancellable(&cancel),
        );
        let rules: Vec<_> = filtered
            .iter()
            .map(|finding| finding.rule_id().as_bytes().to_vec())
            .collect();
        if termination.is_none() {
            assert_eq!(rules, [b"b-keep".to_vec()]);
        } else {
            // A cancelled result is a prefix: nothing decided, the dropped
            // finding alone, or the keeper alone.
            assert!(
                rules.is_empty() || rules == [b"a-drop".to_vec()] || rules == [b"b-keep".to_vec()],
                "{allowed}"
            );
            seen_prefix_with_drop |= rules == [b"a-drop".to_vec()];
        }
    }
    assert!(seen_prefix_with_drop);
}

/// Native patterns that the prefilter derives from one pass, as in
/// `scan_fragment_with_context`, or `None` when the pass must use the native
/// automaton.
fn prefilter_native_words(engine: &Engine, raw: &[u8]) -> Option<Box<[u64]>> {
    let mut words = engine.empty_native_words()?;
    let mut lowered = Vec::new();
    if !lowercase_into(raw, &mut lowered).kept_ascii {
        return None;
    }
    for found in engine
        .prefilter
        .as_ref()
        .unwrap()
        .find_overlapping_iter(&lowered)
    {
        engine.record_prefilter_native(&mut words, found.pattern().as_usize());
    }
    Some(words.into_boxed_slice())
}

#[test]
fn prefilter_finds_native_patterns_like_the_native_automaton() {
    let engine = Engine::builder(ConfigLoader::new().load_default().unwrap())
        .build()
        .unwrap();
    let matcher = engine.native_keyword_matcher.as_ref().unwrap();
    assert_eq!(matcher.kind(), AhoCorasickKind::ContiguousNFA);
    assert!(engine.native_from_prefilter);
    // Every native pattern: ASCII keywords and required literals.
    let mut patterns = BTreeSet::new();
    for rule in engine.config.rules.values() {
        for keyword in rule.native_keywords.iter().flatten() {
            if let NativeKeyword::Ascii(text) = keyword {
                patterns.insert(text.as_bytes().to_ascii_lowercase());
            }
        }
        for set in rule_required_literals(rule) {
            patterns.extend(set.iter().map(|literal| literal.to_vec()));
        }
    }
    assert!(patterns.len() > 400);
    let mut inputs = Vec::new();
    for (index, pattern) in patterns.iter().enumerate() {
        // Mixed case, with non-ASCII and invalid bytes beside the pattern.
        let mixed = pattern
            .iter()
            .enumerate()
            .map(|(at, byte)| {
                if (at + index) % 2 == 0 {
                    byte.to_ascii_uppercase()
                } else {
                    *byte
                }
            })
            .collect::<Vec<_>>();
        let mut input = mixed.clone();
        input.extend_from_slice("é".as_bytes());
        input.extend_from_slice(&mixed);
        input.push(0xff);
        inputs.push(mixed);
        inputs.push(input);
        // A pattern split by a non-ASCII rune or an invalid byte is absent.
        let middle = pattern.len() / 2;
        for separator in ["é".as_bytes(), b"\xff".as_slice()] {
            let mut split = pattern[..middle].to_vec();
            split.extend_from_slice(separator);
            split.extend_from_slice(&pattern[middle..]);
            inputs.push(split);
        }
    }
    inputs.push(patterns.iter().flatten().copied().collect());
    let mut compared = 0;
    for input in &inputs {
        if let Some(words) = prefilter_native_words(&engine, input) {
            assert_eq!(
                words,
                native_keyword_words(matcher, input),
                "{}",
                String::from_utf8_lossy(input)
            );
            compared += 1;
        }
    }
    assert_eq!(compared, inputs.len());
    // A non-ASCII rune that lowercases to ASCII leaves the pass to the
    // native automaton: the Kelvin sign lowers to `k` but is not `k`.
    for rune in ["\u{212a}", "\u{130}"] {
        let input = format!("{rune}ey");
        assert!(prefilter_native_words(&engine, input.as_bytes()).is_none());
    }
}

#[test]
fn rules_with_keywords_also_need_their_required_literals() {
    let engine = engine(
        r#"
[[rules]]
id = "lob-like"
regex = '''[a-z]{0,5}?lob[ a-z]{0,3}=((?:live|test)_[a-f0-9]{4})'''
secretGroup = 1
keywords = ["test_", "live_"]
"#,
    );
    // The `live_`/`test_` set repeats the keywords and is left out.
    let rule = engine.config.rules.values().next().unwrap();
    assert_eq!(
        rule_required_literals(rule),
        [&Box::from([Box::from(b"lob".as_slice())])]
    );
    let scan = |input: &[u8]| {
        let outcome = engine.scan_fragment_controlled(
            &Fragment::new(input),
            &ScanOptions::default(),
            &ScanControl::unlimited(),
        );
        assert!(outcome.is_complete());
        (
            outcome.findings().len(),
            outcome.usage().normalization_bytes(),
        )
    };
    assert_eq!(scan(b"mylob=test_ab12").0, 1);
    assert_eq!(scan(b"x lob =live_00ff").0, 1);
    // A search over input with an invalid byte charges its normalization.
    // Without `lob` the search is skipped and charges nothing.
    let (found, searched) = scan(b"mylob=test_ab1z\xff");
    assert_eq!(found, 0);
    assert!(searched > 0);
    assert_eq!(scan(b"mylab=test_ab12\xff"), (0, 0));
}

#[test]
fn native_keyword_misses_charge_like_the_detection_path() {
    // The full path visits every rule and skips the fast gates, so it is the
    // reference for findings, usage and where a work budget stops the scan.
    let engine = Engine::builder(ConfigLoader::new().load_default().unwrap())
        .build()
        .unwrap();
    let gates = engine.native_fast_gates.iter().flatten().count();
    let native = engine
        .config
        .rules
        .values()
        .filter(|rule| rule.native_required.is_some() || rule.native_byte_matcher.is_some())
        .count();
    let skip = engine
        .config
        .rules
        .values()
        .filter(|rule| {
            (rule.native_required.is_some() || rule.native_byte_matcher.is_some())
                && rule.skip_report
        })
        .count();
    // Every reporting native rule with ASCII keywords, which is all but the
    // keyword-less ones.
    assert!(
        gates >= 25,
        "{gates} of {native} native rules, {skip} skipReport"
    );
    let token = ["ghp_", "abcdefghijklmnopqrstuvwxyz0123456789"].concat();
    let inputs = [
        "plain text without any keyword\n".to_owned(),
        format!("export GITHUB_TOKEN={token}\nmore text\n"),
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n".to_owned(),
        "caf\u{e9} au lait\n".to_owned(),
    ];
    let options = ScanOptions::default();
    for input in &inputs {
        let fragment = Fragment::new(input.as_bytes());
        let scan = |control: &ScanControl<'_>| {
            let fast = engine.scan_fragment_controlled(&fragment, &options, control);
            let mut context = ScanContext::new(*control);
            context.visit_every_rule = true;
            context.skip_native_fast_gates = true;
            let full = engine.scan_fragment_with_context(
                &fragment,
                &options,
                &mut context,
                &mut ScanBuffers::default(),
            );
            (fast, full)
        };
        let (fast, full) = scan(&ScanControl::unlimited());
        assert_eq!(fast.findings(), full.findings(), "{input:?}");
        assert_eq!(fast.usage(), full.usage(), "{input:?}");
        let used = fast.usage().work_units();
        assert!(used > 100, "{input:?}: {used}");
        // Every work limit stops both scans at the same point.
        for limit in (0..=used).step_by(7).chain([used - 1]) {
            let control =
                ScanControl::unlimited().with_budget(ScanBudget::unlimited().max_work_units(limit));
            let (fast, full) = scan(&control);
            assert_eq!(
                fast.termination(),
                full.termination(),
                "{input:?} at {limit}"
            );
            assert_eq!(fast.findings(), full.findings(), "{input:?} at {limit}");
            assert_eq!(fast.usage(), full.usage(), "{input:?} at {limit}");
        }
    }
}

#[test]
fn deferred_byte_matchers_count_captures_like_their_built_matchers() {
    let engine = Engine::builder(ConfigLoader::new().load_default().unwrap())
        .build()
        .unwrap();
    let mut checked = 0;
    for rule in engine.config.rules.values() {
        if let Some(regex) = &rule.native_byte_matcher {
            assert_eq!(
                regex.capture_count(),
                regex.built_capture_count(),
                "{}",
                rule.id
            );
            checked += 1;
        }
    }
    assert!(checked >= 50, "{checked}");
    for pattern in [r"a(b)(?:c)(?P<d>e)", r"(?i)(x|(y))z", "plain"] {
        let regex = crate::regex::NativeByteRegex::compile(pattern).unwrap();
        assert_eq!(
            regex.capture_count(),
            regex.built_capture_count(),
            "{pattern}"
        );
    }
}

/// The entropy check rejects `entropy` of 7.5 or more as unreachable. An ASCII
/// secret reaches at most 7, but non-ASCII runes count as one symbol each
/// over the length in bytes, so a mix goes above 7, though not to 7.5.
#[test]
fn the_scalar_entropy_goes_above_7_only_with_non_ascii_runes() {
    let ascii = (0_u8..128).collect::<Vec<_>>();
    assert_eq!(shannon_entropy(&ascii).to_bits(), 7.0_f64.to_bits());
    assert_eq!(
        shannon_entropy(&ascii.repeat(30)).to_bits(),
        7.0_f64.to_bits()
    );
    let mut mixed = ascii.repeat(30);
    for code in 0x80_u32..0x800 {
        let mut buffer = [0; 4];
        mixed.extend_from_slice(
            char::from_u32(code)
                .unwrap()
                .encode_utf8(&mut buffer)
                .as_bytes(),
        );
    }
    assert_eq!(mixed.len(), 128 * 30 + 1_920 * 2);
    let entropy = shannon_entropy(&mixed);
    assert!(entropy > 7.22 && entropy < 7.23, "{entropy}");
}

#[test]
fn findings_that_start_in_the_continued_bytes_are_left_to_the_next_fragment() {
    let detector = engine(
        "[[rules]]\nid = 'token'\nregex = '''TOKEN_[A-Z]{4}'''\n\
         [[rules]]\nid = 'decoded'\nregex = '''DECODED_[A-Z]{4}'''\n",
    );
    // Byte offsets: the first token at 0, the second at 20 and the third
    // at 40. The content is 51 bytes long.
    let content = b"TOKEN_AAAA.........\nTOKEN_BBBB..........TOKEN_CCCC\n".to_vec();
    assert_eq!(content.len(), 51);
    let secrets = |continued: usize| {
        let fragment = Fragment::builder(content.clone())
            .continued_bytes(continued)
            .build();
        detector
            .scan_fragment(&fragment, &ScanOptions::default())
            .into_findings()
            .iter()
            .map(|finding| finding.secret().as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    let all = [
        b"TOKEN_AAAA".to_vec(),
        b"TOKEN_BBBB".to_vec(),
        b"TOKEN_CCCC".to_vec(),
    ];
    assert_eq!(secrets(0), all);
    // The last 11 bytes hold the third token: it is left out.
    assert_eq!(secrets(11), all[..2]);
    // A finding that starts before the continued bytes and ends in them is
    // kept: the next fragment does not see its start.
    assert_eq!(secrets(5), all);
    // The second token starts at byte 20, the first byte of the last 31.
    assert_eq!(secrets(30), all[..2]);
    assert_eq!(secrets(31), all[..1]);
    // More than the content leaves every finding to the next fragment.
    assert!(secrets(1_000).is_empty());

    // A decoded finding counts from the start of its encoded text.
    let encoded = base64::engine::general_purpose::STANDARD.encode(b"DECODED_ABCD");
    let content = format!("value = {encoded}\n").into_bytes();
    let decoded = |continued: usize| {
        let fragment = Fragment::builder(content.clone())
            .continued_bytes(continued)
            .build();
        detector
            .scan_fragment(
                &fragment,
                &ScanOptions::builder().max_decode_depth(1).build(),
            )
            .into_findings()
            .len()
    };
    // The encoded text starts at byte 8, so 8 bytes stay before the
    // continued ones when they are the last `content.len() - 8`.
    let covering = content.len() - "value = ".len();
    assert_eq!(decoded(0), 1);
    assert_eq!(decoded(covering - 1), 1);
    assert_eq!(decoded(covering), 0);

    // One encoded text that holds two values and reaches into the continued
    // bytes: each value is placed by its share of the encoded text, so only
    // the second one is left to the next fragment.
    let text = format!("DECODED_AAAA {} DECODED_BBBB", ".".repeat(60));
    assert_eq!(text.len(), 86);
    let encoded = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
    assert_eq!(encoded.len(), 116);
    let content = format!("value = {encoded}\n").into_bytes();
    assert_eq!(content.len(), 125);
    let secrets = |continued: usize| {
        let fragment = Fragment::builder(content.clone())
            .continued_bytes(continued)
            .build();
        detector
            .scan_fragment(
                &fragment,
                &ScanOptions::builder().max_decode_depth(1).build(),
            )
            .into_findings()
            .iter()
            .map(|finding| finding.secret().as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    let both = [b"DECODED_AAAA".to_vec(), b"DECODED_BBBB".to_vec()];
    assert_eq!(secrets(0), both);
    // The second value is 74 of the 86 decoded bytes in: about byte
    // 8 + 74 * 116 / 86 = 107 of the input.
    assert_eq!(secrets(125 - 110), both);
    assert_eq!(secrets(125 - 100), both[..1]);
    assert!(secrets(125 - 8).is_empty());
}

#[test]
fn a_composite_finding_across_the_continued_bytes_is_reported_once() {
    let detector = engine(
        "[[rules]]\nid = 'user-token'\nregex = '''usertok=([a-z0-9]{12})'''\nkeywords = ['usertok']\n\
         [[rules.required]]\nid = 'nearby-pw'\nwithinLines = 3\n\
         [[rules]]\nid = 'nearby-pw'\nregex = '''pwval=([A-Za-z0-9]{16})'''\nkeywords = ['pwval']\n",
    );
    let primary = "usertok=ab12cd34ef56\n";
    let required = "pwval=Q7m2Z9v4L1c8R5s0\n";
    let rules = |content: &str, continued: usize| {
        let fragment = Fragment::builder(content.as_bytes().to_vec())
            .continued_bytes(continued)
            .build();
        let mut rules = detector
            .scan_fragment(&fragment, &ScanOptions::default())
            .into_findings()
            .iter()
            .map(|finding| String::from_utf8_lossy(finding.rule_id().as_bytes()).into_owned())
            .collect::<Vec<_>>();
        rules.sort();
        rules
    };
    let both = ["nearby-pw".to_owned(), "user-token".to_owned()];
    // The primary match before the continued bytes and its required match
    // in them: this fragment reports the composite finding, and the
    // required rule's own finding is left to the next fragment.
    let content = format!("{primary}{required}");
    assert_eq!(rules(&content, 0), both);
    assert_eq!(rules(&content, required.len()), ["user-token"]);
    // The primary match in the continued bytes and its required match
    // before them: the next fragment cannot see the required match, so this
    // one reports the composite finding.
    let content = format!("{required}{primary}");
    assert_eq!(rules(&content, primary.len()), both);
    // Both in the continued bytes: the next fragment reports them.
    assert!(rules(&content, content.len()).is_empty());
    // On one long line whose repeat starts inside it, a composite finding
    // well before the repeat stays with this fragment.
    let line = format!(
        "{} {} {}\n",
        primary.trim_end(),
        required.trim_end(),
        "x".repeat(200)
    );
    assert_eq!(rules(&line, 100), both);
}

#[test]
fn a_generic_match_that_starts_a_line_before_another_rule_is_dropped() {
    let detector = Engine::builder(ConfigLoader::new().load_default().unwrap())
        .build()
        .unwrap();
    let token = ["gh", "p_", "q7m2z9v4l1c8r5s0n6b3", "x3k9d2f7h1j5w8y4"].concat();
    for content in [
        format!("const apiKey =\n  \"{token}\";\n"),
        format!("const apiKey = \"{token}\";\n"),
    ] {
        let rules = detector
            .scan_fragment(&Fragment::new(content.as_bytes()), &ScanOptions::default())
            .into_findings()
            .iter()
            .map(|finding| String::from_utf8_lossy(finding.rule_id().as_bytes()).into_owned())
            .collect::<Vec<_>>();
        assert_eq!(rules, ["github-pat"], "{content:?}");
    }
    // A generic value that no other rule reports stays reported.
    let value = ["Zx9Qw7Er", "3Tq8Lp2M", "k5Vn4Bc6"].concat();
    let rules = detector
        .scan_fragment(
            &Fragment::new(format!("const apiKey =\n  \"{value}\";\n").as_bytes()),
            &ScanOptions::default(),
        )
        .into_findings()
        .iter()
        .map(|finding| String::from_utf8_lossy(finding.rule_id().as_bytes()).into_owned())
        .collect::<Vec<_>>();
    assert_eq!(rules, ["generic-api-key"]);
}

#[test]
fn a_decoded_finding_ends_with_its_encoded_text_before_a_line_break() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    let detector = Engine::builder(ConfigLoader::new().load_default().unwrap())
        .build()
        .unwrap();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"synthetic","n":1}"#);
    let signature = URL_SAFE_NO_PAD.encode((0..32).collect::<Vec<u8>>());
    let jwt = format!("{header}.{payload}.{signature}");
    let encoded = STANDARD.encode(jwt.as_bytes());
    assert_eq!(encoded.len(), 156);
    let options = ScanOptions::builder().max_decode_depth(5).build();
    let decoded_jwt = |content: String| {
        detector
            .scan_fragment(&Fragment::new(content.as_bytes()), &options)
            .into_findings()
            .iter()
            .find(|finding| {
                finding.rule_id().as_bytes() == b"jwt"
                    && finding
                        .tags()
                        .iter()
                        .any(|tag| tag.as_bytes() == b"decoded:base64")
            })
            .map(|finding| {
                let location = finding.location();
                (
                    location.start_line(),
                    location.start_column(),
                    location.end_line(),
                    location.end_column(),
                )
            })
            .unwrap()
    };
    // On the first of three lines, and on the last line: the finding ends on
    // its own line, at the last encoded byte (columns on later lines are the
    // position plus 1).
    assert_eq!(
        decoded_jwt(format!("{encoded}\nsecond line\nthird line\n")),
        (1, 1, 1, 156)
    );
    assert_eq!(
        decoded_jwt(format!("first line\n{encoded}\n")),
        (2, 2, 2, 157)
    );
    // A space after the encoded text is part of the match, as in raw text.
    assert_eq!(
        decoded_jwt(format!("{encoded} trailing text\nsecond line\n")),
        (1, 1, 1, 157)
    );
}

#[test]
fn a_value_after_a_quoted_name_that_holds_a_keyword_is_found() {
    let detector = Engine::builder(ConfigLoader::new().load_default().unwrap())
        .build()
        .unwrap();
    let findings = |content: String| {
        detector
            .scan_fragment(&Fragment::new(content.as_bytes()), &ScanOptions::default())
            .into_findings()
            .iter()
            .map(|finding| {
                (
                    String::from_utf8_lossy(finding.rule_id().as_bytes()).into_owned(),
                    String::from_utf8_lossy(finding.secret().as_bytes()).into_owned(),
                )
            })
            .collect::<Vec<_>>()
    };
    let value = ["jIhKtJ0Rlg", "LKOmxgJTeKdNnF"].concat();
    let generic = |secret: &str| vec![("generic-api-key".to_owned(), secret.to_owned())];
    // The first match takes `access_token` as its secret, which is rejected;
    // the search from it finds the value.
    assert_eq!(
        findings(format!("[\"auth\", \"access_token\", \"{value}\"]\n")),
        generic(&value)
    );
    assert_eq!(
        findings(format!(
            "config.set(\"auth\", \"access_token\", \"{value}\")\n"
        )),
        generic(&value)
    );
    assert_eq!(
        findings(format!("[\"access_token\", \"{value}\"]\n")),
        generic(&value)
    );
    // An unquoted value that ends its line is found. The search after a
    // match stays on the line where the match ends, which bounds its cost,
    // so a value on the next line is not found.
    assert_eq!(
        findings(format!("auth, access_token, {value}\n")),
        generic(&value)
    );
    assert!(findings(format!("\"auth\", \"access_token\",\n\"{value}\"\n")).is_empty());
    // The first match reports the name, which holds the keyword, and the
    // search from it reports the value too.
    let name = format!("team-a-discord-bot-name-{}", "0".repeat(8));
    let discord = ["ujzde8gxd6ncf10e", "pf91dhodzdoc9is0"].concat();
    let found = findings(format!("[\"discord\", \"{name}\", \"{discord}\"]\n"));
    assert!(
        found.contains(&("discord-client-secret".to_owned(), discord.clone())),
        "{found:?}"
    );
    assert!(
        found.contains(&("discord-client-secret".to_owned(), name)),
        "{found:?}"
    );
}

#[test]
fn the_search_after_a_match_finds_a_keyword_in_any_case() {
    let detector = engine(
        "[[rules]]\nid = 'ru-password'\n\
         regex = '''(?i)пароль[^\",]*\"\\s*,\\s*\"([^\"]{3,40})\"'''\n\
         keywords = ['пароль']\n",
    );
    let value = ["Q7m2Z9v4", "L1c8R5s0"].concat();
    for name in ["пароль", "ПАРОЛЬ"] {
        let content = format!("[\"{name}\", \"{name}_имя\", \"{value}\"]\n");
        let secrets = detector
            .scan_fragment(&Fragment::new(content.as_bytes()), &ScanOptions::default())
            .into_findings()
            .iter()
            .map(|finding| String::from_utf8_lossy(finding.secret().as_bytes()).into_owned())
            .collect::<Vec<_>>();
        let found = secrets.contains(&value);
        assert!(found, "no value found after the keyword {name}");
    }
}

/// The rule ID and redacted line of each finding of a scan of `content`
/// with redaction at `percent`.
fn redacted_lines(
    detector: &Engine,
    content: &[u8],
    percent: usize,
    decode_depth: usize,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    detector
        .scan_fragment(
            &Fragment::new(content),
            &ScanOptions::builder()
                .redaction_percent(percent)
                .max_decode_depth(decode_depth)
                .build(),
        )
        .into_findings()
        .iter()
        .map(|finding| {
            (
                finding.rule_id().as_bytes().to_vec(),
                finding.line().as_bytes().to_vec(),
            )
        })
        .collect()
}

/// Synthetic tokens for the redaction tests, built at run time.
fn redaction_tokens() -> [String; 2] {
    [
        ["tok", "_Ab3De5Gh7Jk9"].concat(),
        ["tok", "_Zy9Xw7Vu5Ts3"].concat(),
    ]
}

#[test]
fn redacted_findings_on_one_line_share_a_line_that_masks_every_secret() {
    let detector = engine("[[rules]]\nid = 'token'\nregex = '''tok_[A-Za-z0-9]{12}'''\n");
    let [first, second] = redaction_tokens();
    let content = format!("first={first} second={second}\n");
    for (percent, expected) in [
        (100, "first=REDACTED second=REDACTED"),
        (50, "first=tok_Ab3D... second=tok_Zy9X..."),
    ] {
        let lines = redacted_lines(&detector, content.as_bytes(), percent, 0);
        assert_eq!(lines.len(), 2);
        for (_, line) in &lines {
            assert!(line == expected.as_bytes(), "line at {percent}");
        }
    }

    // Many findings on one long line keep one redacted copy of it.
    let mut long = String::new();
    for index in 0..500 {
        write!(long, "tok_{index:012} and some text between ").unwrap();
    }
    assert!(long.len() > 4096);
    let findings = detector
        .scan_fragment(
            &Fragment::new(format!("{long}\n").as_bytes()),
            &ScanOptions::builder().redaction_percent(100).build(),
        )
        .into_findings();
    assert_eq!(findings.len(), 500);
    let first = findings[0].line().as_bytes().as_ptr();
    assert!(
        findings
            .iter()
            .all(|finding| finding.line().as_bytes().as_ptr() == first)
    );
    assert!(!contains_bytes(findings[0].line().as_bytes(), b"tok_"));
}

#[test]
fn redacted_lines_hide_all_of_partly_overlapping_secrets() {
    let detector = engine(
        "[[rules]]\nid = 'front'\nregex = '''FRONT[0-9]{6}'''\n\
         [[rules]]\nid = 'back'\nregex = '''[0-9]{6}BACK'''\n",
    );
    // FRONT123456 and 123456BACK share 123456. At 50 the line keeps the
    // start of the first secret only up to the start of the second.
    for (percent, expected) in [(100, "xREDACTEDx"), (50, "xFRONT...x")] {
        let lines = redacted_lines(&detector, b"xFRONT123456BACKx\n", percent, 0);
        assert_eq!(lines.len(), 2);
        for (_, line) in &lines {
            assert!(line == expected.as_bytes(), "line at {percent}");
        }
    }
}

#[test]
fn redacted_lines_hide_the_secret_of_a_finding_over_several_lines() {
    let detector = engine(
        "[[rules]]\nid = 'token'\nregex = '''tok_[A-Za-z0-9]{12}'''\n\
         [[rules]]\nid = 'block'\nregex = '''BEGIN\\r?\\n(K[A-Z0-9]{10}\\r?\\n[A-Z0-9]{6})'''\n\
         secretGroup = 1\n",
    );
    let [first, second] = redaction_tokens();
    let content = format!("a={first} BEGIN\nKABCDEFGHIJ\nKLMNOP {second}\n");
    let lines = redacted_lines(&detector, content.as_bytes(), 100, 0);
    let expected: [(&[u8], &[u8]); 3] = [
        (b"block", b"a=REDACTED BEGIN\nREDACTED REDACTED"),
        (b"token", b"a=REDACTED BEGIN"),
        // The line of the third line starts inside the secret of the block,
        // so it starts with the marker.
        (b"token", b"REDACTED REDACTED"),
    ];
    assert_eq!(lines.len(), expected.len());
    for (index, ((rule, line), (expected_rule, expected_line))) in
        lines.iter().zip(expected).enumerate()
    {
        assert_eq!(rule.as_slice(), expected_rule, "finding {index}");
        assert!(line == expected_line, "line of finding {index}");
    }
}

#[test]
fn redacted_lines_hide_the_encoded_form_of_a_decoded_secret() {
    let detector = engine(
        "[[rules]]\nid = 'token'\nregex = '''tok_[A-Za-z0-9]{12}'''\n\
         [[rules]]\nid = 'marker'\nregex = '''MARK-([A-Z]{4})'''\nsecretGroup = 1\n\
         keywords = ['mark-']\n",
    );
    let [first, _] = redaction_tokens();
    let encoded = base64::engine::general_purpose::STANDARD.encode("id: MARK-WXYZ okay");
    // The encoded value has no exact secret range, so it is masked
    // completely at any percent.
    for (line_end, percent, expected) in [
        ("\n", 100, "a=REDACTED b=REDACTED"),
        ("\n", 50, "a=tok_Ab3D... b=REDACTED"),
        ("\r\n", 100, "a=REDACTED b=REDACTED\r"),
        ("\r\n", 50, "a=tok_Ab3D... b=REDACTED\r"),
    ] {
        let content = format!("a={first} b={encoded}{line_end}");
        let lines = redacted_lines(&detector, content.as_bytes(), percent, 1);
        let rules = lines
            .iter()
            .map(|(rule, _)| rule.as_slice())
            .collect::<Vec<_>>();
        assert_eq!(rules, [b"token".as_slice(), b"marker"]);
        for (_, line) in &lines {
            assert!(line == expected.as_bytes(), "line at {percent}");
        }
    }
}

#[test]
fn redacted_lines_keep_whole_characters() {
    let detector = engine("[[rules]]\nid = 'wide'\nregex = '''S[é]{5}'''\n");
    // The secret has 11 bytes. Half of it, rounded to even, is 6 bytes,
    // which ends inside the third character, so 5 bytes are kept.
    let lines = redacted_lines(&detector, "v=Séééééx\r\n".as_bytes(), 50, 0);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].1 == "v=Séé...x\r".as_bytes(), "the line differs");
}
