//! Default rule cases that the recorded generator samples do not cover: the
//! two Dropbox rules without samples, every positive sample after one or two
//! layers of encoding, and the rules that Rustleaks changed so that each
//! secret has a finding with its exact range.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rustleaks_core::Engine;
use rustleaks_core::config::{CompiledConfig, ConfigLoader};
use rustleaks_core::model::{
    ByteRange, ByteText, Finding, FindingRange, Fragment, Location, ScanOptions,
};
use serde::Deserialize;

fn default_config() -> &'static CompiledConfig {
    static CONFIG: OnceLock<CompiledConfig> = OnceLock::new();
    CONFIG.get_or_init(|| ConfigLoader::new().load_default().unwrap())
}

fn single_rule(rule: &str) -> Engine {
    Engine::builder(default_config().select_rules([rule]).unwrap())
        .build()
        .unwrap()
}

fn scan(engine: &Engine, input: &[u8], depth: usize) -> Vec<Finding> {
    let outcome = engine.scan_fragment(
        &Fragment::builder(input).start_line(0).build(),
        &ScanOptions::builder().max_decode_depth(depth).build(),
    );
    assert!(outcome.is_complete());
    outcome.findings().to_vec()
}

fn exact(start: usize, end: usize) -> FindingRange {
    FindingRange::Exact(ByteRange::new(start, end).unwrap())
}

// Synthetic body characters. They avoid the global allowlist stopwords and
// the words `true`, `false` and `null`.
fn body(alphabet: &str, length: usize) -> String {
    alphabet.chars().cycle().take(length).collect()
}

// Both Dropbox token rules share this prefix (from the default rule text):
// `(?i)[\w.-]{0,50}?(?:dropbox)(?:[ \t\w.-]{0,20})[\s'"]{0,3}` then an
// operator, up to five quote, space or `=` bytes, the secret group, and one
// terminator: a quote, backtick, whitespace, `;`, an escaped `n` or `r`, the
// end of the text, a character other than an ASCII letter, digit, `_`, `(`,
// `+`, `.`, `/`, `=`, `[`, `{`, `-`, `,`, `:`, `>`, `|` or `?`, or a period
// before such a character that is not whitespace, a quote or a backtick, or a
// period at the end. A Dropbox value can hold the keyword, and `,`, `:`, `>`,
// `|` and `?` are also assignment operators, so they do not end the value.
// The secret is the first capture group.
fn assert_dropbox(rule: &str, secret: &str) {
    let engine = single_rule(rule);
    // (bytes before the match, match up to the secret, bytes after the
    // secret, terminator bytes inside the match). The lazy name prefix makes
    // the match start at the first byte that can begin a name.
    for (before, assignment, tail, terminator) in [
        ("", "DROPBOX_TOKEN = \"", "\"", 1),
        ("", "dropbox_token: '", "'", 1),
        ("", "my.dropbox-token=", ";", 1),
        ("", "Dropbox_Token := `", "`", 1),
        ("\"", "dropboxToken\": \"", "\",", 1),
        ("x\n", "DROPBOX_TOKEN=", "", 0),
        ("x\n", "dropbox_key => ", "\\n", 2),
        ("x\n  ", "dropbox: ", " # comment", 1),
        // Punctuation that cannot continue a token and is not an operator
        // ends it, and so does a period before such a character.
        ("", "dropbox_token = ", "!", 1),
        ("keys(", "dropbox=", "), next", 1),
        ("x\n", "Dropbox: ", ".)", 2),
    ] {
        let input = format!("{before}{assignment}{secret}{tail}");
        let findings = scan(&engine, input.as_bytes(), 0);
        assert_eq!(findings.len(), 1, "{rule}: {assignment}");
        let finding = &findings[0];
        let start = before.len();
        let secret_start = start + assignment.len();
        let secret_end = secret_start + secret.len();
        let match_end = secret_end + terminator;
        assert_eq!(finding.rule_id().as_bytes(), rule.as_bytes());
        assert_eq!(finding.secret().as_bytes(), secret.as_bytes());
        assert_eq!(
            finding.match_text().as_bytes(),
            &input.as_bytes()[start..match_end]
        );
        assert_eq!(finding.secret_range(), exact(secret_start, secret_end));
        assert_eq!(finding.match_range(), exact(start, match_end));
        // Columns count from 1 on the first line and from the preceding LF
        // on later lines. The end column is the column of the last byte.
        let (line, origin) = if before.starts_with("x\n") {
            (1, 1)
        } else {
            (0, 0)
        };
        assert_eq!(
            finding.location(),
            Location::new(line, line, start - origin + 1, match_end - origin).unwrap(),
            "{rule}: {assignment}"
        );
    }
}

#[test]
fn dropbox_short_lived_token_has_exact_spans() {
    let secret = format!("sl.{}", body("Q7m2Z9v4L1c8R5s0N6b3X-_=", 135));
    assert_dropbox("dropbox-short-lived-api-token", &secret);
}

#[test]
fn dropbox_long_lived_token_has_exact_spans() {
    let secret = format!(
        "{}AAAAAAAAAA{}",
        body("q7m2z9v4l1c8", 11),
        body("Q7m2Z9v4L1c8R5s0N6b3X-_=", 43)
    );
    assert_dropbox("dropbox-long-lived-api-token", &secret);
}

#[test]
fn dropbox_token_near_misses_are_not_reported() {
    let short_body = body("Q7m2Z9v4L1c8R5s0N6b3X-_=", 135);
    let long_head = body("q7m2z9v4l1c8", 11);
    let long_tail = body("Q7m2Z9v4L1c8R5s0N6b3X-_=", 43);
    let cases = [
        (
            "dropbox-short-lived-api-token",
            format!("DROPBOX_TOKEN = \"sl.{short_body}\""),
        ),
        // One body byte short or long leaves no terminator after the group.
        (
            "dropbox-short-lived-api-token",
            format!("DROPBOX_TOKEN = \"sl.{}\"", &short_body[1..]),
        ),
        (
            "dropbox-short-lived-api-token",
            format!("DROPBOX_TOKEN = \"sl.{short_body}Q\""),
        ),
        // The prefix is `sl.`, not `sl-`.
        (
            "dropbox-short-lived-api-token",
            format!("DROPBOX_TOKEN = \"sl-{short_body}\""),
        ),
        // A byte outside the body class.
        (
            "dropbox-short-lived-api-token",
            format!(
                "DROPBOX_TOKEN = \"sl.{}!{}\"",
                &short_body[..67],
                &short_body[68..]
            ),
        ),
        // The keyword is required.
        (
            "dropbox-short-lived-api-token",
            format!("DRPBOX_TOKEN = \"sl.{short_body}\""),
        ),
        // No assignment operator between the name and the value.
        (
            "dropbox-short-lived-api-token",
            format!("DROPBOX_TOKEN \"sl.{short_body}\""),
        ),
        (
            "dropbox-long-lived-api-token",
            format!("DROPBOX_TOKEN = \"{long_head}AAAAAAAAAA{long_tail}\""),
        ),
        // Nine `A` bytes instead of ten.
        (
            "dropbox-long-lived-api-token",
            format!("DROPBOX_TOKEN = \"{long_head}qAAAAAAAAA{long_tail}\""),
        ),
        (
            "dropbox-long-lived-api-token",
            format!(
                "DROPBOX_TOKEN = \"{long_head}AAAAAAAAAA{}\"",
                &long_tail[1..]
            ),
        ),
        // A `/` can continue a Base64 value or a path, so it does not end
        // the token.
        (
            "dropbox-long-lived-api-token",
            format!("DROPBOX_TOKEN = \"{long_head}AAAAAAAAAA{long_tail}/\""),
        ),
        (
            "dropbox-long-lived-api-token",
            format!("TOKEN = \"{long_head}AAAAAAAAAA{long_tail}\""),
        ),
        // An assignment operator, or a period before a space, does not end
        // a value that can hold the keyword.
        (
            "dropbox-long-lived-api-token",
            format!("DROPBOX_TOKEN = {long_head}AAAAAAAAAA{long_tail}, next"),
        ),
        (
            "dropbox-long-lived-api-token",
            format!("DROPBOX_TOKEN = {long_head}AAAAAAAAAA{long_tail}: next"),
        ),
        (
            "dropbox-long-lived-api-token",
            format!("DROPBOX_TOKEN = {long_head}AAAAAAAAAA{long_tail}. Next"),
        ),
    ];
    // The first case of each rule is the positive control.
    for (index, (rule, input)) in cases.iter().enumerate() {
        let expected = usize::from(index == 0 || index == 7);
        assert_eq!(
            scan(&single_rule(rule), input.as_bytes(), 0).len(),
            expected,
            "{rule}: case {index}"
        );
    }
}

#[derive(Deserialize)]
struct Sample {
    case_id: String,
    rule_id: String,
    polarity: String,
    input_base64: String,
    findings: Vec<SampleFinding>,
}

#[derive(Deserialize)]
struct SampleFinding {
    match_base64: String,
    secret_base64: String,
}

fn ordinary_positives() -> Vec<Sample> {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/generator-corpus/samples-v1.jsonl");
    fs::read_to_string(corpus)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Sample>(line).unwrap())
        .filter(|sample| sample.polarity == "ordinary_true")
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Encoding {
    Percent,
    Unicode,
    Hex,
    Base64,
}

impl Encoding {
    // Independent encoders; they do not call the decoder under test.
    fn encode(self, value: &[u8]) -> Vec<u8> {
        if self == Self::Base64 {
            return STANDARD.encode(value).into_bytes();
        }
        let mut encoded = String::new();
        for byte in value {
            match self {
                Self::Percent => write!(encoded, "%{byte:02X}"),
                Self::Unicode => write!(encoded, "\\u{byte:04x}"),
                Self::Hex => write!(encoded, "{byte:02x}"),
                Self::Base64 => unreachable!(),
            }
            .unwrap();
        }
        encoded.into_bytes()
    }

    const fn tag(self) -> &'static str {
        match self {
            Self::Percent => "decoded:percent",
            Self::Unicode => "decoded:unicode",
            Self::Hex => "decoded:hex",
            Self::Base64 => "decoded:base64",
        }
    }

    /// Whether the decoder takes the whole encoded text as one
    /// candidate of this kind and restores the original bytes, from the
    /// candidate patterns and the per-kind output filters:
    /// percent, hex and Base64 keep a result only when every byte is in
    /// 0x09..=0x7e; hex needs at least 32 digits; Base64 needs 16 characters
    /// and one of `0-9+/-_`, and loses to the hex pattern when 32 hex digits
    /// start the text; unicode escapes restore only ASCII bytes. The unicode
    /// pattern `(?:U\+[a-fA-F0-9]{4}(?:\s|$))+` cannot take Base64 text of 16
    /// or more characters: it needs whitespace or the end after six bytes.
    fn restores(self, value: &[u8], encoded: &[u8]) -> bool {
        let printable = value.iter().all(|byte| (0x09..=0x7e).contains(byte));
        match self {
            Self::Percent => printable,
            Self::Unicode => value.is_ascii(),
            Self::Hex => printable && encoded.len() >= 32,
            Self::Base64 => {
                printable
                    && encoded.len() >= 16
                    && encoded
                        .iter()
                        .any(|byte| matches!(byte, b'0'..=b'9' | b'+' | b'/' | b'-' | b'_'))
                    && !(encoded.len() >= 32 && encoded[..32].iter().all(u8::is_ascii_hexdigit))
            }
        }
    }
}

fn tags(finding: &Finding) -> Vec<&[u8]> {
    finding.tags().iter().map(ByteText::as_bytes).collect()
}

/// Runs every positive sample through `chain` and checks the decoded finding
/// against the recorded depth-0 match and secret.
fn assert_encoded_samples(chain: &[Encoding]) -> (usize, usize) {
    let samples = ordinary_positives();
    assert_eq!(samples.len(), 6_368);
    let mut engines = BTreeMap::new();
    let mut restored = 0;
    let mut not_restored = 0;
    let mut failures = Vec::new();
    for sample in &samples {
        let engine = engines
            .entry(sample.rule_id.clone())
            .or_insert_with(|| single_rule(&sample.rule_id));
        let value = STANDARD.decode(&sample.input_base64).unwrap();
        let mut encoded = value.clone();
        let mut expected_restored = true;
        for encoding in chain {
            let next = encoding.encode(&encoded);
            expected_restored &= encoding.restores(&encoded, &next);
            encoded = next;
        }
        let findings = scan(engine, &encoded, chain.len());
        // The encoded text alone never matches the owning rule, so every
        // finding comes from decoded text.
        let decoded = findings
            .iter()
            .filter(|finding| {
                tags(finding).contains(&format!("decode-depth:{}", chain.len()).as_bytes())
            })
            .collect::<Vec<_>>();
        if decoded.len() != findings.len() {
            failures.push(format!("{}: raw finding on encoded text", sample.case_id));
            continue;
        }
        if !expected_restored {
            not_restored += 1;
            // Percent, hex and Base64 drop an unprintable result. Unicode
            // escapes decode to different bytes instead, so make no claim.
            if !chain.contains(&Encoding::Unicode) && !findings.is_empty() {
                failures.push(format!("{}: decoded an unrestorable value", sample.case_id));
            }
            continue;
        }
        restored += 1;
        // Most samples record one finding. Two Fly.io samples record two
        // macaroons that a comma joins. The decoded findings are the recorded
        // ones, in order.
        assert!(!sample.findings.is_empty(), "{}", sample.case_id);
        if decoded.len() != sample.findings.len() {
            failures.push(format!("{}: {} findings", sample.case_id, decoded.len()));
            continue;
        }
        let mut expected_tags = Vec::new();
        for encoding in [
            Encoding::Percent,
            Encoding::Unicode,
            Encoding::Hex,
            Encoding::Base64,
        ] {
            if chain.contains(&encoding) {
                expected_tags.push(encoding.tag().as_bytes().to_vec());
            }
        }
        expected_tags.push(format!("decode-depth:{}", chain.len()).into_bytes());
        for (finding, expected) in decoded.iter().zip(&sample.findings) {
            // The encoded text is one line, so the location covers all of it.
            if finding.rule_id().as_bytes() != sample.rule_id.as_bytes()
                || finding.match_text().as_bytes()
                    != STANDARD.decode(&expected.match_base64).unwrap().as_slice()
                || finding.secret().as_bytes()
                    != STANDARD.decode(&expected.secret_base64).unwrap().as_slice()
                || tags(finding) != expected_tags.iter().map(Vec::as_slice).collect::<Vec<_>>()
                || finding.location() != Location::new(0, 0, 1, encoded.len()).unwrap()
                || finding.match_range() != FindingRange::Unavailable
                || finding.secret_range() != FindingRange::Unavailable
            {
                failures.push(format!("{}: decoded finding differs", sample.case_id));
            }
        }
    }
    assert!(failures.is_empty(), "{chain:?}: {failures:#?}");
    (restored, not_restored)
}

// Each expected pair is (restored, not restored), counted from the recorded
// inputs with the rule in `Encoding::restores`. `GEN/JWT/ordinary_true/0052`
// holds UTF-8 bytes above 0x7e, so no encoding restores it. Encoded twice,
// `GEN/AWS/ordinary_true/0031` and `GEN/AWS/ordinary_true/0046` become Base64
// text without a digit or `+/-_`, which the decoder does not decode.
#[test]
fn every_positive_sample_is_found_inside_base64_at_depth_one() {
    assert_eq!(assert_encoded_samples(&[Encoding::Base64]), (6_367, 1));
}

#[test]
fn every_positive_sample_is_found_inside_hex_at_depth_one() {
    assert_eq!(assert_encoded_samples(&[Encoding::Hex]), (6_367, 1));
}

#[test]
fn every_positive_sample_is_found_inside_percent_encoding_at_depth_one() {
    assert_eq!(assert_encoded_samples(&[Encoding::Percent]), (6_367, 1));
}

#[test]
fn every_positive_sample_is_found_inside_unicode_escapes_at_depth_one() {
    assert_eq!(assert_encoded_samples(&[Encoding::Unicode]), (6_367, 1));
}

#[test]
fn every_positive_sample_is_found_inside_two_base64_layers_at_depth_two() {
    assert_eq!(
        assert_encoded_samples(&[Encoding::Base64, Encoding::Base64]),
        (6_365, 3)
    );
}

#[test]
fn every_positive_sample_is_found_inside_hex_then_base64_at_depth_two() {
    assert_eq!(
        assert_encoded_samples(&[Encoding::Hex, Encoding::Base64]),
        (6_367, 1)
    );
}

#[test]
fn one_layer_short_of_the_depth_finds_nothing() {
    let engine = single_rule("dropbox-short-lived-api-token");
    let secret = format!("sl.{}", body("Q7m2Z9v4L1c8R5s0N6b3X-_=", 135));
    let plain = format!("DROPBOX_TOKEN = \"{secret}\"");
    let once = Encoding::Base64.encode(plain.as_bytes());
    let twice = Encoding::Base64.encode(&once);
    assert_eq!(scan(&engine, plain.as_bytes(), 0).len(), 1);
    assert!(scan(&engine, &once, 0).is_empty());
    assert_eq!(scan(&engine, &once, 1).len(), 1);
    assert!(scan(&engine, &twice, 1).is_empty());
    assert_eq!(scan(&engine, &twice, 2).len(), 1);
    assert_eq!(scan(&engine, &twice, 5).len(), 1);
}

// The default private-key rule:
// `(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S-]{64,}?KEY(?: BLOCK)?-----`
// It has no capture group, so the secret is the whole match. The lazy body
// ends at the first `KEY-----` or `KEY BLOCK-----` after at least 64 bytes.
// The armor lines are built at run time so this file holds no key text.
fn armor(word: &str, label: &str) -> String {
    let dashes = "-".repeat(5);
    format!("{dashes}{word} {label}{dashes}")
}

fn key_body(lines: usize, separator: &str) -> String {
    (0..lines)
        .map(|line| body(&"Q7m2Z9v4L1c8R5s0N6b3X+/a"[line % 3..], 64))
        .collect::<Vec<_>>()
        .join(separator)
}

fn count_lf(bytes: &[u8]) -> usize {
    bytes.iter().map(|byte| usize::from(*byte == b'\n')).sum()
}

/// Location of `start..end`, from the column rule used above.
fn span_location(text: &[u8], start: usize, end: usize) -> Location {
    let position = |index: usize| {
        let before = &text[..index];
        let line = count_lf(before);
        let column = before
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(index + 1, |lf| index - lf + 1);
        (line, column)
    };
    let (start_line, start_column) = position(start);
    let (end_line, end_column) = position(end - 1);
    Location::new(start_line, end_line, start_column, end_column).unwrap()
}

/// Checks that `text` holds exactly the private keys that start at the
/// `BEGIN` armor offsets in `starts` and end after the following `END` armor.
fn assert_private_keys(name: &str, text: &str, starts: &[usize]) {
    let findings = scan(&single_rule("private-key"), text.as_bytes(), 0);
    assert_eq!(findings.len(), starts.len(), "{name}");
    let dashes = "-".repeat(5);
    for (finding, &start) in findings.iter().zip(starts) {
        // The match ends with the dashes that close the next END armor.
        let end_armor = start + text[start..].find(&format!("{dashes}END")).unwrap();
        let end = end_armor + 5 + text[end_armor + 5..].find(&dashes).unwrap() + 5;
        assert_eq!(
            finding.secret().as_bytes(),
            &text.as_bytes()[start..end],
            "{name}"
        );
        assert_eq!(
            finding.match_text().as_bytes(),
            &text.as_bytes()[start..end],
            "{name}"
        );
        assert_eq!(finding.match_range(), exact(start, end), "{name}");
        assert_eq!(finding.secret_range(), exact(start, end), "{name}");
        assert_eq!(
            finding.location(),
            span_location(text.as_bytes(), start, end),
            "{name}"
        );
    }
}

#[test]
fn private_keys_have_exact_offsets_with_lf_and_crlf_lines() {
    for (label, newline) in [("RSA PRIVATE KEY", "\n"), ("PRIVATE KEY", "\r\n")] {
        let text = [
            "# deploy key".to_owned(),
            armor("BEGIN", label),
            key_body(3, newline),
            armor("END", label),
            String::new(),
        ]
        .join(newline);
        let start = "# deploy key".len() + newline.len();
        assert_private_keys(label, &text, &[start]);
    }
}

#[test]
fn private_keys_with_numbered_lines_keep_the_numbers_inside_the_match() {
    // `cat -n` output: a right-aligned number and a tab before every line.
    let lines = [
        armor("BEGIN", "OPENSSH PRIVATE KEY"),
        key_body(1, ""),
        key_body(1, "").to_lowercase(),
        armor("END", "OPENSSH PRIVATE KEY"),
    ];
    let mut text = String::new();
    for (index, line) in lines.iter().enumerate() {
        writeln!(text, "{:>6}\t{line}", index + 1).unwrap();
    }
    assert_private_keys("numbered", &text, &[7]);
}

#[test]
fn private_keys_in_one_ini_value_and_pgp_blocks_have_exact_offsets() {
    // An INI value that holds the key with escaped line breaks.
    let prefix = "[ssh]\nhost = example.invalid\nidentity = ";
    let text = format!(
        "{prefix}{}\\n{}\\n{}\nport = 22\n",
        armor("BEGIN", "EC PRIVATE KEY"),
        key_body(2, "\\n"),
        armor("END", "EC PRIVATE KEY")
    );
    assert_private_keys("ini", &text, &[prefix.len()]);

    let text = format!(
        "{}\n\n{}\n{}\n",
        armor("BEGIN", "PGP PRIVATE KEY BLOCK"),
        key_body(2, "\n"),
        armor("END", "PGP PRIVATE KEY BLOCK")
    );
    assert_private_keys("pgp", &text, &[0]);

    // Two keys in one file give two findings; lowercase armor also matches.
    let first = format!(
        "{}\n{}\n{}\n",
        armor("BEGIN", "PRIVATE KEY"),
        key_body(2, "\n"),
        armor("END", "PRIVATE KEY")
    );
    let second = format!(
        "{}\n{}\n{}\n",
        armor("begin", "private key"),
        key_body(2, "\n"),
        armor("END", "PRIVATE KEY")
    );
    let text = format!("{first}\n{second}");
    assert_private_keys("two", &text, &[0, first.len() + 1]);
}

#[test]
fn private_key_placeholders_follow_the_body_length_rule() {
    // A body under 64 bytes is not a key.
    let short = format!(
        "{}\n{}\n{}\n",
        armor("BEGIN", "PRIVATE KEY"),
        "REPLACE_ME",
        armor("END", "PRIVATE KEY")
    );
    assert_private_keys("short placeholder", &short, &[]);
    let header_only = format!("key: \"{}\"\n", armor("BEGIN", "PRIVATE KEY"));
    assert_private_keys("header only", &header_only, &[]);
    // The rule has no placeholder filter: a long placeholder body is a match.
    let long = format!(
        "{}\n{}\n{}\n",
        armor("BEGIN", "PRIVATE KEY"),
        "PASTE_YOUR_KEY_HERE_".repeat(4),
        armor("END", "PRIVATE KEY")
    );
    assert_private_keys("long placeholder", &long, &[0]);
    // Without the END armor nothing matches, however long the body is.
    let open = format!("{}\n{}\n", armor("BEGIN", "PRIVATE KEY"), key_body(8, "\n"));
    assert_private_keys("no end", &open, &[]);
}

// Rules that Rustleaks changed so that each secret has a finding with its
// exact range. Each expected finding is (secret, secret start, match start,
// match end) on line 0 of the input.

type Spans = (String, usize, usize, usize);

fn spans(rule: &str, input: &str) -> Vec<Spans> {
    scan(&single_rule(rule), input.as_bytes(), 0)
        .iter()
        .map(|finding| {
            assert_eq!(finding.rule_id().as_bytes(), rule.as_bytes());
            let secret = finding.secret_range().exact().unwrap();
            let matched = finding.match_range().exact().unwrap();
            assert_eq!(
                finding.match_text().as_bytes(),
                &input.as_bytes()[matched.as_range()]
            );
            assert_eq!(
                finding.secret().as_bytes(),
                &input.as_bytes()[secret.as_range()]
            );
            let location = finding.location();
            if location.start_line() == 0 {
                assert_eq!(
                    location,
                    Location::new(0, 0, matched.start() + 1, matched.end()).unwrap()
                );
            }
            (
                finding.secret().to_string_lossy().into_owned(),
                secret.start(),
                matched.start(),
                matched.end(),
            )
        })
        .collect()
}

/// The expected spans of `secret` at its `nth` place in `input`, with the
/// match from `match_start` to `match_end`.
fn at(input: &str, secret: &str, nth: usize, match_start: usize, match_end: usize) -> Spans {
    let (start, _) = input.match_indices(secret).nth(nth).unwrap();
    (secret.to_owned(), start, match_start, match_end)
}

/// Shannon entropy of ASCII text as a finding reports it: symbol counts
/// over the length, in binary64, then converted to binary32.
#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "short test inputs; findings report binary32"
)]
fn reported_entropy(text: &str) -> f32 {
    let mut counts = BTreeMap::<u8, usize>::new();
    for byte in text.bytes() {
        *counts.entry(byte).or_default() += 1;
    }
    let length = text.len() as f64;
    counts
        .into_values()
        .map(|count| {
            let frequency = count as f64 / length;
            -frequency * frequency.log2()
        })
        .sum::<f64>() as f32
}

/// Checks the secret, match and entropy of the one finding of `rule` on
/// `input`. A baseline compares these fields, so a baseline made before
/// the secret became the whole match does not cover the finding.
fn assert_whole_match_finding(rule: &str, input: &str, value: &str) {
    let findings = scan(&single_rule(rule), input.as_bytes(), 0);
    assert_eq!(findings.len(), 1, "{rule}");
    let finding = &findings[0];
    assert_eq!(finding.secret().as_bytes(), value.as_bytes(), "{rule}");
    assert_eq!(finding.match_text().as_bytes(), value.as_bytes(), "{rule}");
    assert_eq!(
        finding.entropy().to_bits(),
        reported_entropy(value).to_bits(),
        "{rule}"
    );
}

#[test]
fn microsoft_teams_webhook_reports_the_whole_url() {
    const RULE: &str = "microsoft-teams-webhook";
    let id = |seed: &str| [8, 4, 4, 4, 12].map(|length| body(seed, length)).join("-");
    let url = [
        "https://acme.webhook.office.com/webhookb2/",
        &id("q7m2z9v4l1c8"),
        "@",
        &id("r5s0n6b3x2k4"),
        "/IncomingWebhook/",
        &body("h3k8p1w6x9d4t7n2", 32),
        "/",
        &id("b5c0q7m2z9v4"),
    ]
    .concat();
    let input = format!("url: {url}\n");
    assert_eq!(spans(RULE, &input), [at(&input, &url, 0, 5, 5 + url.len())]);
    assert_whole_match_finding(RULE, &input, &url);
    // Two groups of four in the first ID instead of three.
    let short = url.replacen("-q7m2-", "-", 1);
    assert_ne!(short, url);
    assert!(spans(RULE, &format!("url: {short}\n")).is_empty());
}

#[test]
fn jwt_base64_reports_the_token_up_to_its_first_line_break() {
    const RULE: &str = "jwt-base64";
    // `ZXlK` and an encoded `alg` header key, then 40 or more body bytes.
    let token = format!("ZXlKaGJHY2lPaU{}", body("Q7m2Z9v4L1c8R5s0N6b3X", 48));
    let input = format!("token: {token}\n");
    assert_eq!(
        spans(RULE, &input),
        [at(&input, &token, 0, 7, 7 + token.len())]
    );
    assert_whole_match_finding(RULE, &input, &token);
    // The rule has no entropy check, so a placeholder body of one repeated
    // byte is reported, as before.
    let placeholder = format!("ZXlKaGJHY2lPaU{}", "A".repeat(48));
    let input = format!("token: {placeholder}\n");
    assert_eq!(
        spans(RULE, &input),
        [at(&input, &placeholder, 0, 7, 7 + placeholder.len())]
    );
    // 39 body bytes are too few, and an unknown header key does not match.
    // A line break is a body byte, so the quotes end these tokens.
    let short = &token[..token.len() - 9];
    assert!(spans(RULE, &format!("token: \"{short}\"\n")).is_empty());
    let unknown = token.replacen("aGJHY2lPaU", "zzzzzzzzzz", 1);
    assert!(spans(RULE, &format!("token: \"{unknown}\"\n")).is_empty());
}

/// The secret and match ranges of the one `jwt-base64` finding on `input`.
fn jwt_ranges(input: &str) -> (FindingRange, FindingRange) {
    let findings = scan(&single_rule("jwt-base64"), input.as_bytes(), 0);
    assert_eq!(findings.len(), 1);
    (findings[0].secret_range(), findings[0].match_range())
}

#[test]
fn jwt_base64_does_not_read_the_lines_after_the_token() {
    let token = format!("ZXlKaGJHY2lPaU{}", body("Q7m2Z9v4L1c8R5s0N6b3X", 48));
    let start = "SESSION=".len();
    let end = start + token.len();
    // The secret and the match stop at the line break.
    let input = format!("SESSION={token}\nDATABASE_HOST=db.internal\n");
    assert_eq!(jwt_ranges(&input), (exact(start, end), exact(start, end)));
    // Text after the token does not reach the rule's stopwords or secret
    // allowlists: a stopword in the next line does not hide the token.
    let config = ConfigLoader::new()
        .load_toml(
            "[extend]\nuseDefault = true\n[[rules]]\nid = 'jwt-base64'\n\
             [[rules.allowlists]]\nstopwords = ['test']\n",
        )
        .unwrap();
    let extended = Engine::builder(config.select_rules(["jwt-base64"]).unwrap())
        .build()
        .unwrap();
    let flag = format!("SESSION={token}\nTEST_MODE=false\n");
    let found = scan(&extended, flag.as_bytes(), 0);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].secret_range(), exact(start, end));
    // Lines of filler after the token are not part of the finding.
    let filler = format!(
        "SESSION={token}\n{}\n{}\n{}\n",
        "-".repeat(40),
        "_".repeat(40),
        "/".repeat(40)
    );
    assert_eq!(jwt_ranges(&filler), (exact(start, end), exact(start, end)));
    // A token wrapped after 40 or more body bytes, at 64 or 76 characters
    // as Base64 encoders do: the secret and the match are the first line,
    // so a report that hides the secret shows no line of the token.
    for width in [64, 76] {
        let long = format!("ZXlKaGJHY2lPaU{}", body("Q7m2Z9v4L1c8R5s0N6b3X", 150));
        let lines = long
            .as_bytes()
            .chunks(width)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>();
        assert!(lines.len() > 2);
        let wrapped = lines.join("\n") + "\n";
        assert_eq!(
            jwt_ranges(&wrapped),
            (exact(0, width), exact(0, width)),
            "{width}"
        );
    }
    // A token wrapped before 40 body bytes has no first-line secret, so the
    // secret is the whole match.
    let (head, tail) = token.split_at(30);
    let early = format!("SESSION={head}\n{tail}\n");
    assert_eq!(
        jwt_ranges(&early),
        (exact(start, early.len() - 1), exact(start, early.len() - 1))
    );
}

#[test]
fn jwt_base64_reports_each_token_on_consecutive_lines() {
    const RULE: &str = "jwt-base64";
    // Three tokens with the encoded header keys `alg`, `typ` and `kid`, each
    // with 48 body bytes.
    let tokens = [
        ("ZXlKaGJHY2lPaU", "Q7m2Z9v4L1c8R5s0N6b3X"),
        ("ZXlKMGVYQWlPaUp", "h3k8P1w6X9d4T7n2B5c0"),
        ("ZXlKcmFXUWlP", "r5S0n6B3x2K4q7M2z9V4"),
    ]
    .map(|(head, seed)| format!("{head}{}", body(seed, 48)));
    // A line that starts with `ZXlK` ends the match of an unpadded token
    // before its line break. A padded token ends at its padding.
    for padding in ["", "=", "=="] {
        for newline in ["\n", "\r\n"] {
            let lines = tokens.clone().map(|token| format!("{token}{padding}"));
            let input = lines.join(newline) + newline;
            let expected: Vec<Spans> = lines
                .iter()
                .map(|line| {
                    let start = input.find(line.as_str()).unwrap();
                    at(&input, line, 0, start, start + line.len())
                })
                .collect();
            assert_eq!(spans(RULE, &input), expected, "{padding:?} {newline:?}");
        }
    }
    // A next line that starts with `ZXlK` but is too short to be a token
    // also ends the match, and has no finding.
    let token = &tokens[0];
    let short = format!("ZXlKaGJHY2lPaU{}", body("N6b3X2k4", 20));
    let input = format!("{token}\n{short}\n");
    assert_eq!(
        jwt_ranges(&input),
        (exact(0, token.len()), exact(0, token.len()))
    );
    // A next line that starts with another case of `ZXlK`, or with part of
    // it and then another body byte, is not part of the finding either.
    for start in ["zxlk", "ZXLK", "ZXlk", "ZxlK", "ZXl_", "ZX9", "Z/"] {
        let input = format!("{token}\n{start}{}\n", body("N6b3X2k4", 20));
        assert_eq!(
            jwt_ranges(&input),
            (exact(0, token.len()), exact(0, token.len())),
            "{start}"
        );
    }
}

#[test]
fn jwt_base64_match_ends_at_the_first_line_break() {
    let token = format!("ZXlKaGJHY2lPaU{}", body("Q7m2Z9v4L1c8R5s0N6b3X", 48));
    let only_token = (exact(0, token.len()), exact(0, token.len()));
    // The match of an unpadded token ends at its line break, whatever
    // follows: the end of the input, blank lines and CR bytes, a line of
    // `=` padding, or the start of another token, which has no finding.
    for after in [
        "\n",
        "\r\n",
        "\r\n\r\n",
        "\n\n",
        "\n==\n",
        "\r\n==\r\n",
        "\nZ\n",
        "\nZX\n",
        "\nZXl\n",
        "\nZXlK",
        "\nZXlK\n",
    ] {
        let input = format!("{token}{after}");
        assert_eq!(jwt_ranges(&input), only_token, "{after:?}");
    }
    // So does more body text after blank lines.
    let input = format!("{token}\n\nQ7m2Z9v4\n");
    assert_eq!(jwt_ranges(&input), only_token);
}

/// A JWT whose header is `header` and whose payload holds a `sub` of
/// `subject_len` bytes, with a 32-byte signature, in standard Base64.
fn encoded_jwt(header: &str, subject_len: usize) -> String {
    let payload = format!("{{\"sub\":\"{}\"}}", body("q7m2z9v4l1c8", subject_len));
    let signature = (0_u8..32).map(|byte| byte * 7 + 3).collect::<Vec<_>>();
    let jwt = [
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload),
        URL_SAFE_NO_PAD.encode(signature),
    ]
    .join(".");
    STANDARD.encode(jwt)
}

const JWT_HEADER: &str = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";

/// `text` split into lines of `width` bytes, each followed by `newline`.
fn wrap(text: &str, width: usize, newline: &str) -> String {
    text.as_bytes()
        .chunks(width)
        .map(|line| std::str::from_utf8(line).unwrap().to_owned() + newline)
        .collect()
}

#[test]
fn jwt_base64_joins_a_token_that_a_base64_encoder_wrapped() {
    // Subjects of 100, 101 and 102 bytes give each padding length.
    for subject_len in [100, 101, 102] {
        let padded = encoded_jwt(JWT_HEADER, subject_len);
        let unpadded = padded.trim_end_matches('=').to_owned();
        for token in [&padded, &unpadded] {
            for width in [60, 64, 76] {
                for newline in ["\n", "\r\n"] {
                    let input = wrap(token, width, newline);
                    assert!(input.matches(newline).count() > 2);
                    // One finding: the token and the line breaks in it.
                    let end = input.len() - newline.len();
                    let findings = scan(&single_rule("jwt-base64"), input.as_bytes(), 0);
                    assert_eq!(findings.len(), 1, "{subject_len} {width} {newline:?}");
                    let finding = &findings[0];
                    assert_eq!(finding.secret_range(), exact(0, end));
                    assert_eq!(finding.match_range(), exact(0, end));
                    assert_eq!(finding.secret().as_bytes(), &input.as_bytes()[..end]);
                    let lines = token.len().div_ceil(width);
                    let location = finding.location();
                    assert_eq!((location.start_line(), location.start_column()), (0, 1));
                    // On a later line, the end column counts from the line
                    // break before it, as for any match over lines.
                    assert_eq!(
                        (location.end_line(), location.end_column()),
                        (lines - 1, token.len() - (lines - 1) * width + 1)
                    );
                }
            }
        }
    }
}

#[test]
fn jwt_base64_join_takes_a_payload_on_the_next_line() {
    // A 35-byte header: it and its `.` are the 48 bytes that the first line
    // of 64 Base64 bytes decodes to, so the second line starts with the
    // encoded payload, `ZXlK`.
    let header = "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"k\":\"x\"}";
    assert_eq!(header.len(), 35);
    let input = wrap(&encoded_jwt(header, 100), 64, "\n");
    assert!(input[65..].starts_with("ZXlK"));
    let end = input.len() - 1;
    assert_eq!(jwt_ranges(&input), (exact(0, end), exact(0, end)));
    // After a last line that does not end with a header and its `.`, a line
    // that starts with `ZXlK` starts another token.
    let first = wrap(&encoded_jwt(JWT_HEADER, 100), 64, "\n");
    let two = format!("{first}{input}");
    let ranges = scan(&single_rule("jwt-base64"), two.as_bytes(), 0)
        .iter()
        .map(Finding::secret_range)
        .collect::<Vec<_>>();
    assert_eq!(
        ranges,
        [exact(0, first.len() - 1), exact(first.len(), two.len() - 1)]
    );
    // A short payload line ends the token. The regex match that starts on
    // it runs on over the next line, a token of its own, and the search
    // after the joined match finds that token.
    let short = STANDARD
        .encode(
            [
                URL_SAFE_NO_PAD.encode(header),
                URL_SAFE_NO_PAD.encode("{\"sub\":\"x\"}"),
                "c2ln".to_owned(),
            ]
            .join("."),
        )
        .trim_end_matches('=')
        .to_owned();
    let next = encoded_jwt(JWT_HEADER, 100);
    let input = format!("{}{next}\n", wrap(&short, 64, "\n"));
    let ranges = scan(&single_rule("jwt-base64"), input.as_bytes(), 0)
        .iter()
        .map(Finding::secret_range)
        .collect::<Vec<_>>();
    let end = short.len() + 1;
    assert_eq!(
        ranges,
        [exact(0, end), exact(end + 1, end + 1 + next.len())]
    );
}

#[test]
fn jwt_base64_join_stops_after_a_full_last_line() {
    // A JWT of 96 bytes, whose Base64 text is two full lines of 64 bytes.
    let token = (1..40)
        .map(|subject_len| encoded_jwt(JWT_HEADER, subject_len))
        .find(|token| token.len() == 128)
        .unwrap();
    let wrapped = wrap(&token, 64, "\n");
    let whole = (exact(0, 129), exact(0, 129));
    assert_eq!(jwt_ranges(&wrapped), whole);
    // A next line that is not part of the token: a word, Base64 of other
    // bytes, or text with three more `.` than the two of the JWT.
    for after in ["EOF", "Q7m2Z9v4", "YS5iLmMuZA=="] {
        let input = format!("{wrapped}{after}\n");
        assert_eq!(jwt_ranges(&input), whole, "{after}");
    }
    // Text with two more `.` is taken, as a JWE has four.
    let input = format!("{wrapped}YS5iLmM=\n");
    let end = input.len() - 1;
    assert_eq!(jwt_ranges(&input), (exact(0, end), exact(0, end)));
}

#[test]
fn jwt_base64_join_reads_only_wrapped_base64_jwt_lines() {
    let token = encoded_jwt(JWT_HEADER, 150);
    let first_line = |width: usize| (exact(0, width), exact(0, width));
    // An unwrapped token, then a line of the same Base64 text.
    let input = format!("{token}\n{}\n", &token[64..128]);
    assert_eq!(
        jwt_ranges(&input),
        (exact(0, token.len()), exact(0, token.len()))
    );
    // Lines of 80 bytes.
    assert_eq!(jwt_ranges(&wrap(&token, 80, "\n")), first_line(80));
    // Indented later lines.
    let indented = wrap(&token, 64, "\n").replace('\n', "\n  ");
    assert_eq!(jwt_ranges(&indented), first_line(64));
    // A first line that does not decode to JWT characters.
    let other = format!("ZXlKaGJHY2lPaU{}", body("Q7m2Z9v4L1c8R5s0N6b3X", 150));
    assert_eq!(jwt_ranges(&wrap(&other, 64, "\n")), first_line(64));
    // A first line of 64 bytes after other text on its line is joined.
    let input = format!("token: {}", wrap(&token, 64, "\n"));
    let end = input.len() - 1;
    assert_eq!(jwt_ranges(&input), (exact(7, end), exact(7, end)));
}

#[test]
fn jwt_base64_join_never_changes_whether_a_token_is_reported() {
    let token = encoded_jwt(JWT_HEADER, 150);
    let input = wrap(&token, 64, "\n");
    let (first, later) = (&token[20..32], &token[140..152]);
    assert!(!token[..64].contains(later) && !token[64..].contains(first));
    let secret_ranges = |allowlist: &str| {
        let config = ConfigLoader::new()
            .load_toml(&format!(
                "[extend]\nuseDefault = true\n[[rules]]\nid = 'jwt-base64'\n\
                 [[rules.allowlists]]\n{allowlist}\n"
            ))
            .unwrap();
        let engine = Engine::builder(config.select_rules(["jwt-base64"]).unwrap())
            .build()
            .unwrap();
        scan(&engine, input.as_bytes(), 0)
            .iter()
            .map(Finding::secret_range)
            .collect::<Vec<_>>()
    };
    // A stopword or an allowlist regex that only a later line holds would
    // hide the joined finding, so the first line is reported unjoined.
    assert_eq!(
        secret_ranges(&format!("stopwords = ['{}']", later.to_lowercase())),
        [exact(0, 64)]
    );
    for target in ["secret", "match", "line"] {
        assert_eq!(
            secret_ranges(&format!("regexTarget = '{target}'\nregexes = ['{later}']")),
            [exact(0, 64)],
            "{target}"
        );
    }
    // One that the first line holds hides the token, joined or not.
    assert!(secret_ranges(&format!("stopwords = ['{}']", first.to_lowercase())).is_empty());
    for target in ["secret", "match", "line"] {
        assert!(
            secret_ranges(&format!("regexTarget = '{target}'\nregexes = ['{first}']")).is_empty(),
            "{target}"
        );
    }
    // Neither: the joined finding.
    assert_eq!(
        secret_ranges("stopwords = ['not-in-the-token']"),
        [exact(0, input.len() - 1)]
    );
}

#[test]
fn jwt_base64_join_that_is_not_reported_hides_no_later_match() {
    // A 35-byte header fills the first line of 64 Base64 bytes with itself
    // and its `.`, so the second line starts with the encoded payload.
    let header = "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"k\":\"x\"}";
    let wrapped = wrap(&encoded_jwt(header, 100), 64, "\n");
    assert!(wrapped[65..].starts_with("ZXlK") && wrapped.matches('\n').count() > 3);
    // An allow comment hides the first line. The payload line is then
    // reported from its own match, joined over the lines after it.
    let input = format!("# gitleaks:allow {wrapped}");
    let start = input.find('\n').unwrap() + 1;
    let ranges = scan(&single_rule("jwt-base64"), input.as_bytes(), 0)
        .iter()
        .map(Finding::secret_range)
        .collect::<Vec<_>>();
    assert_eq!(ranges, [exact(start, input.len() - 1)]);
    // A line allowlist that matches only the third line hides both joined
    // candidates, so the first and second lines are each reported alone.
    let third = &wrapped[130..142];
    let config = ConfigLoader::new()
        .load_toml(&format!(
            "[extend]\nuseDefault = true\n[[rules]]\nid = 'jwt-base64'\n\
             [[rules.allowlists]]\nregexTarget = 'line'\nregexes = ['{third}']\n"
        ))
        .unwrap();
    let engine = Engine::builder(config.select_rules(["jwt-base64"]).unwrap())
        .build()
        .unwrap();
    let ranges = scan(&engine, wrapped.as_bytes(), 0)
        .iter()
        .map(Finding::secret_range)
        .collect::<Vec<_>>();
    assert_eq!(ranges, [exact(0, 64), exact(65, 129)]);
}

#[test]
fn jwt_base64_join_at_the_end_of_a_fragment() {
    let token = encoded_jwt(JWT_HEADER, 150);
    let wrapped = wrap(&token, 64, "\n");
    let unterminated = wrapped.trim_end_matches('\n');
    let lines = unterminated.matches('\n').count() + 1;
    let last_len = unterminated.len() - unterminated.rfind('\n').unwrap() - 1;
    let scan_part = |continued: usize| {
        let outcome = single_rule("jwt-base64").scan_fragment(
            &Fragment::builder(unterminated)
                .start_line(0)
                .continued_bytes(continued)
                .build(),
            &ScanOptions::default(),
        );
        assert!(outcome.is_complete());
        outcome.findings().to_vec()
    };
    // At the end of the input, the last line is taken. As `reports.md` says
    // for a match that runs to the end of a file without a final newline,
    // the end line is the start line and the end column is 0; the last line
    // and column give the real end, counted as on other later lines.
    let [finding] = &scan_part(0)[..] else {
        panic!("one finding expected");
    };
    assert_eq!(finding.secret_range(), exact(0, unterminated.len()));
    let location = finding.location();
    assert_eq!(
        [
            location.start_line(),
            location.end_line(),
            location.end_column(),
            location.last_line(),
            location.last_column()
        ],
        [0, 0, 0, lines - 1, last_len + 1]
    );
    // When the next part repeats the end of this one, a line that the end of
    // the part cuts is not taken.
    let [finding] = &scan_part(8)[..] else {
        panic!("one finding expected");
    };
    let before_last = unterminated.rfind('\n').unwrap();
    assert_eq!(finding.secret_range(), exact(0, before_last));
}

#[test]
fn jwt_base64_join_takes_base64_of_other_jwt_characters() {
    // A known limit: a line of Base64 of text that a JWT can hold, such as
    // `hello-world.foo_bar`, after a first line of 76 bytes, is taken.
    let first = &encoded_jwt(JWT_HEADER, 150)[..76];
    let next = STANDARD.encode("hello-world.foo_bar");
    let input = format!("{first}\n{next}\n");
    let end = input.len() - 1;
    assert_eq!(jwt_ranges(&input), (exact(0, end), exact(0, end)));
    // Base64 of text with a byte that a JWT does not hold is not taken.
    let input = format!("{first}\n{}\n", STANDARD.encode("hello world"));
    assert_eq!(jwt_ranges(&input), (exact(0, 76), exact(0, 76)));
}

#[test]
fn jwt_base64_join_is_dropped_when_a_configuration_replaces_the_regex() {
    let input = wrap(&encoded_jwt(JWT_HEADER, 150), 64, "\n");
    let extended = |rule: &str| {
        let config = ConfigLoader::new()
            .load_toml(&format!(
                "[extend]\nuseDefault = true\n[[rules]]\nid = 'jwt-base64'\n{rule}\n"
            ))
            .unwrap();
        let engine = Engine::builder(config.select_rules(["jwt-base64"]).unwrap())
            .build()
            .unwrap();
        scan(&engine, input.as_bytes(), 0)
            .iter()
            .map(Finding::secret_range)
            .collect::<Vec<_>>()
    };
    // The join reads the lines after a match of the built-in regex.
    assert_eq!(
        extended("regex = '''ZXlK[A-Za-z0-9+/]{40,}'''")[0],
        exact(0, 64)
    );
    // A configuration that only adds to the rule keeps the join.
    assert_eq!(extended("tags = ['jwt']"), [exact(0, input.len() - 1)]);
}

#[test]
fn azure_ad_client_secrets_next_to_each_other_each_have_a_finding() {
    const RULE: &str = "azure-ad-client-secret";
    let secret = |head: &str| format!("{head}8Q~{}", body("Q7m2Z9v4L1c8R5s0N6b3X-_.~", 34));
    let [one, two, three] = ["abc", "Def", "g_h"].map(secret);
    // Secrets that start with `~` or `.` after a consumed delimiter.
    let [tilde_two, dot_three] = ["~bc", ".de"].map(secret);
    for list in [[&one, &two, &three], [&one, &tilde_two, &dot_three]] {
        for separator in [" ", "\n", ",", "\r\n"] {
            let input = format!("{}{separator}{}{separator}{}\n", list[0], list[1], list[2]);
            // Secret start and length; `spans` checks that each secret is
            // the input bytes at its range.
            let ranges = spans(RULE, &input)
                .iter()
                .map(|(secret, start, _, _)| (*start, secret.len()))
                .collect::<Vec<_>>();
            let expected = list.map(|secret| (input.find(secret.as_str()).unwrap(), secret.len()));
            assert_eq!(ranges, expected, "separator {separator:?}");
        }
    }
    // `;` before the secret, and a secret that starts with `~` or `.` at the
    // start of a line.
    let input = format!("key;{two}\n");
    assert_eq!(spans(RULE, &input), [at(&input, &two, 0, 3, 4 + two.len())]);
    let tilde = secret("~ab");
    let input = format!("{one}\n{tilde}\n");
    let found = spans(RULE, &input);
    assert_eq!(found.len(), 2);
    assert_eq!(found[1].0, tilde);
    // Near misses: inside a longer word, and with one body byte too many.
    assert!(spans(RULE, &format!("x{one}\n")).is_empty());
    assert!(spans(RULE, &format!("{one}Q2Z9\n")).is_empty());
}

#[test]
fn sidekiq_sensitive_url_ends_at_any_byte_outside_a_host_name() {
    const RULE: &str = "sidekiq-sensitive-url";
    let credentials = ["c0ffee12", ":", "5eed4bad"].concat();
    let url = format!("https://{credentials}@gems.contribsys.com");
    for tail in ["\n", "", "/", "\"", " ", ")"] {
        let input = format!("source {url}{tail}");
        // The match takes one byte after the host, except a final line
        // break, which is trimmed, and the end of the input.
        let consumed = usize::from(!matches!(tail, "\n" | ""));
        assert_eq!(
            spans(RULE, &input),
            [at(&input, &credentials, 0, 7, 7 + url.len() + consumed)],
            "{tail:?}"
        );
    }
    // Near misses: the host name goes on.
    for tail in ["pany\n", ".evil\n", "-x\n", "_x\n"] {
        assert!(
            spans(RULE, &format!("source {url}{tail}")).is_empty(),
            "{tail:?}"
        );
    }
}

/// Checks that two values are equal without printing them, since they can
/// hold synthetic secrets. The message names only the case.
macro_rules! assert_same {
    ($left:expr, $right:expr, $($message:tt)+) => {{
        let same = $left == $right;
        assert!(same, $($message)+);
    }};
}

/// One `generic-api-key` finding with `secret` at `start` of `input`.
fn assert_generic(input: &str, secret: &str, start: usize) {
    let findings = scan(&single_rule("generic-api-key"), input.as_bytes(), 0);
    assert_eq!(findings.len(), 1, "{input:?}");
    assert_eq!(
        findings[0].secret().as_bytes(),
        secret.as_bytes(),
        "{input:?}"
    );
    assert_eq!(
        findings[0].secret_range(),
        exact(start, start + secret.len()),
        "{input:?}"
    );
}

// `generic-api-key` allows up to five quote, space or `=` bytes between the
// operator and the value. A line break there must not follow two quotes, so
// an empty quoted value such as `TOKEN=""` does not take the next line as
// its value. The next line's own assignment is reported instead.
#[test]
fn generic_api_key_does_not_read_past_an_empty_quoted_value() {
    let value = body("Q7vx9Lm2Rk4pW3nZ", 24);
    for (before, quotes, between) in [
        ("TOKEN=", "\"\"", "\n"),
        ("TOKEN=", "''", "\n\n"),
        ("CLIENT_SECRET = ", "\"\"", "\r\n"),
        ("password: ", "``", "\n"),
    ] {
        let input = format!("{before}{quotes}{between}API_KEY={value}\n");
        let start = input.len() - 1 - value.len();
        assert_generic(&input, &value, start);
    }
    // A value too short to report stays unreported, instead of the next
    // line's whole assignment.
    let findings = scan(
        &single_rule("generic-api-key"),
        b"APIKEY=\"\"\nAPI_KEY=disabled\n",
        0,
    );
    assert!(findings.is_empty());
    // A value alone on the next line is not read either. The other keyword
    // rules read it; see
    // `keyword_rules_read_only_a_lone_value_after_an_empty_value`.
    for between in ["\n", "\n  ", "\r\n\""] {
        let input = format!("TOKEN=\"\"{between}{value}\n");
        assert_same!(lines("generic-api-key", &input), [], "case {between:?}");
    }
}

#[test]
fn generic_api_key_still_reads_a_value_on_the_next_line() {
    let value = body("Q7vx9Lm2Rk4pW3nZ", 24);
    for (before, after) in [
        ("api_key:\n  ", "\n"),
        ("api_key:\n  \"", "\"\n"),
        ("api_key = '\n", "'\n"),
        ("api_key =\r\n", "\r\n"),
        ("api_key = \"", "\"\n"),
    ] {
        let input = format!("{before}{value}{after}");
        assert_generic(&input, &value, before.len());
    }
}

/// Each finding of `rule` in `input`: the secret, where it starts, and the
/// first and last line of the match, counted from 0.
fn lines(rule: &str, input: &str) -> Vec<(String, usize, usize, usize)> {
    scan(&single_rule(rule), input.as_bytes(), 0)
        .iter()
        .map(|finding| {
            let secret = finding.secret_range().exact().unwrap();
            let in_place = finding.secret().as_bytes() == &input.as_bytes()[secret.as_range()];
            assert!(in_place, "the secret is the text at its range");
            (
                String::from_utf8(finding.secret().as_bytes().to_vec()).unwrap(),
                secret.start(),
                finding.location().start_line(),
                finding.location().end_line(),
            )
        })
        .collect()
}

// After an operator at the end of a line, a value on the next line may hold
// `=` only as trailing padding. So the next line's own assignment is not
// read as the value (#287). The inputs are the reproduction of the issue.
#[test]
fn generic_api_key_does_not_read_an_assignment_after_an_operator_at_a_line_end() {
    for (case, input) in [
        "token = <YOUR_TOKEN_HERE>\nAPIKEY=false\n",
        "token = <YOUR_TOKEN_HERE>\r\nAPIKEY=false\r\n",
        "token = <YOUR_TOKEN_HERE>\n  APIKEY=false\n",
        "token = <YOUR_TOKEN_HERE>\nAPI_KEY=false\n",
        "export GITHUB_TOKEN=<YOUR_TOKEN_HERE>\nAPIKEY=false\n",
        "api_key: <YOUR_API_KEY>\nAPIKEY=false\n",
        "TOKEN=\nAPIKEY=false\n",
        "token:\nAPIKEY=false\n",
        "token =>\nAPIKEY=false\n",
        "token,\nAPIKEY=false\n",
        "<token>\nAPIKEY=false\n",
        "TOKEN=\"\"\nAPIKEY=false\n",
        "token = <YOUR_TOKEN_HERE>\nTOKEN=false\n",
        // An empty assignment on the next line is not a value either.
        "TOKEN=\nDEPLOY_REGION_NAME_2=\n",
    ]
    .into_iter()
    .enumerate()
    {
        assert_same!(lines("generic-api-key", input), [], "case {case}");
    }
    // The next line's assignment is reported on its own line, with only its
    // value as the secret, after an unquoted or a quoted empty value.
    let value = body("Tq8vLm2Rk4pXw9", 21);
    for first in [
        "SERVICE_TOKEN=",
        "SERVICE_TOKEN=\"\"",
        "token:",
        "token = <YOUR_TOKEN_HERE>",
    ] {
        for newline in ["\n", "\r\n"] {
            let input = format!("{first}{newline}API_KEY={value}{newline}");
            let start = input.len() - newline.len() - value.len();
            assert_same!(
                lines("generic-api-key", &input),
                [(value.clone(), start, 1, 1)],
                "case {first:?} {newline:?}"
            );
        }
    }
}

// A value alone on the next line is still read, also a padded Base64 value
// and the value of an XML element over three lines.
#[test]
fn generic_api_key_still_reads_a_padded_value_alone_on_the_next_line() {
    let padded = format!("{}==", body("QWxh9ZGRp7bjpv", 26));
    let value = body("Q7vx9Lm2Rk4pW3nZ", 24);
    for (case, (before, secret, after)) in [
        ("api_key:\n  ", &padded, "\n"),
        ("token =\n\"", &padded, "\"\n"),
        ("<apiKey>\n  ", &value, "\n</apiKey>\n"),
        ("secret:\r\n  ", &value, "\r\n"),
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{before}{secret}{after}");
        assert_same!(
            lines("generic-api-key", &input),
            [(secret.clone(), before.len(), 0, 1)],
            "case {case}"
        );
    }
}

// The Gitleaks-based keyword rules other than `generic-api-key` read the
// next line after an operator at the end of a line, such as `NAME=` or
// `name:`, or after an empty quoted value at the end of a line, such as
// `NAME=""`, only as a value by itself. After a line break, a value class
// that holds `=` takes it only as trailing padding, or inside the value on
// an indented line. So the next line's own assignment is never the secret
// of a finding that starts on the first line (#288).
#[test]
fn keyword_rules_read_only_a_lone_value_after_an_empty_value() {
    // (rule, name). `fastly-api-token` reads 32 of `[a-z0-9=_-]`;
    // `adafruit-api-key` reads 32 of `[a-z0-9_-]`, without `=`.
    let token = body("q7m2z9v4l1c8r5s0n6b3x", 32);
    for (rule, name) in [
        ("fastly-api-token", "FASTLY_API_TOKEN"),
        ("adafruit-api-key", "ADAFRUIT_KEY"),
    ] {
        let lower = name.to_ascii_lowercase();
        // The next line is an assignment, or a bare value, cut to the length
        // that the rule reads.
        let assignment = "DEPLOY_REGION=eu-central-qwertzu";
        let bare = "eu-central-qwertzuiop-asdfghjkl";
        assert_eq!(assignment.len(), 32);
        assert_eq!(bare.len(), 31);
        let bare = format!("{bare}x");
        for (form, first) in [
            ("double quotes", format!("{name}=\"\"")),
            ("single quotes", format!("{name}=''")),
            ("no value", format!("{name}=")),
            ("a colon", format!("{lower}:")),
        ] {
            // The assignment is not read; the bare value is.
            let input = format!("{first}\n{assignment}\n");
            assert_same!(lines(rule, &input), [], "{rule}: assignment after {form}");
            let input = format!("{first}\n{bare}\n");
            assert_same!(
                lines(rule, &input),
                [(bare.clone(), first.len() + 1, 0, 1)],
                "{rule}: bare value after {form}"
            );
            // A token in the next line's assignment has a finding on its own
            // line, with only the token as the secret.
            let input = format!("{first}\n{name}={token}\n");
            let start = input.len() - 1 - token.len();
            assert_same!(
                lines(rule, &input),
                [(token.clone(), start, 1, 1)],
                "{rule}: assignment of a token after {form}"
            );
        }
        // A token alone on the next line, and after one quote.
        for (case, before, after) in [
            ("colon, indented", format!("{lower}:\n  "), "\n"),
            ("operator, indented", format!("{lower} =\n    "), "\n"),
            ("operator, quoted", format!("{lower} =\n  \""), "\"\n"),
            ("one quote", format!("{name}=\"\n"), "\"\n"),
            ("empty value", format!("{name}=\"\"\n"), "\n"),
            ("empty value, CRLF", format!("{name}=\"\"\r\n"), "\r\n"),
            ("empty value, indented", format!("{name}=''\n  "), "\n"),
            ("empty value, quoted", format!("{name}=\"\"\n\""), "\"\n"),
            ("space, empty value", format!("{name} = \"\"\n"), "\n"),
        ] {
            let input = format!("{before}{token}{after}");
            assert_same!(
                lines(rule, &input),
                [(token.clone(), before.len(), 0, 1)],
                "{rule}: {case}"
            );
        }
        // The separator holds at most five bytes, so a token indented further
        // after an empty quoted value is not read, as before.
        let input = format!("{name} = \"\"\n    {token}\n");
        assert_same!(lines(rule, &input), [], "{rule}: indented too far");
        // Tokens on the same line keep their findings.
        for (case, before) in [
            ("bare", format!("{name}=")),
            ("double quote", format!("{name} = \"")),
            ("single quote", format!("{lower}: '")),
            ("JSON", format!("\"{lower}\": \"")),
        ] {
            let input = format!("{before}{token}\"\n");
            assert_same!(
                lines(rule, &input),
                [(token.clone(), before.len(), 0, 0)],
                "{rule}: same line, {case}"
            );
        }
    }
    // A padded token on the next line is still read by a rule whose value
    // class holds `=`.
    let padded = format!("{}==", body("q7m2z9v4l1c8r5s0n6b3x", 30));
    let input = format!("fastly_api_token:\n  {padded}\n");
    assert_same!(
        lines("fastly-api-token", &input),
        [(padded.clone(), 20, 0, 1)],
        "padded token on the next line"
    );
    // Such a rule reads an `=` inside the value on the same line and on an
    // indented next line, as in an XML element over three lines, but not
    // on a next line without indentation, where an assignment starts.
    let inner = format!("{}={}", body("q7m2z9v4l1c8r5", 15), body("s0n6b3xk4h", 16));
    for (case, (before, after, expected)) in [
        ("fastly_api_token: ", "\n", Some((0, 0))),
        ("<fastlyToken>\n    ", "\n</fastlyToken>\n", Some((0, 1))),
        ("fastly_api_token:\r\n\t", "\r\n", Some((0, 1))),
        ("FASTLY_API_TOKEN=\"\"\n  ", "\n", Some((0, 1))),
        ("fastly_api_token:\n", "\n", None),
        ("FASTLY_API_TOKEN=\n", "\n", None),
        ("FASTLY_API_TOKEN=\"\"\n", "\n", None),
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{before}{inner}{after}");
        let expected = expected
            .map(|(start, end)| (inner.clone(), before.len(), start, end))
            .into_iter()
            .collect::<Vec<_>>();
        assert_same!(lines("fastly-api-token", &input), expected, "case {case}");
    }
    // `generic-api-key` never reads an `=` inside a value on the next line.
    let input = format!("<apiKey>\n    {inner}\n</apiKey>\n");
    assert_same!(
        lines("generic-api-key", &input),
        [],
        "XML element over three lines"
    );
}

// A UUID alone on the line after `HEROKU_API_KEY=""` is a Heroku API key, as
// after `HEROKU_API_KEY=`. A UUID in the next line's assignment has a finding
// on its own line.
#[test]
fn heroku_api_key_reads_a_lone_uuid_after_an_empty_value() {
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        body("3f9a1c7e", 8),
        body("b2d4", 4),
        body("4e6a", 4),
        body("8c0f", 4),
        body("5d7b9e1a3c2f", 12),
    );
    for (case, first) in [
        ("double quotes", "HEROKU_API_KEY=\"\""),
        ("single quotes", "HEROKU_API_KEY=''"),
        ("no value", "HEROKU_API_KEY="),
        ("a colon", "heroku_api_key:"),
    ] {
        for newline in ["\n", "\r\n"] {
            let input = format!("{first}{newline}{uuid}{newline}");
            assert_same!(
                lines("heroku-api-key", &input),
                [(uuid.clone(), first.len() + newline.len(), 0, 1)],
                "lone UUID after {case}"
            );
            let input = format!("{first}{newline}HEROKU_API_KEY={uuid}{newline}");
            let start = input.len() - newline.len() - uuid.len();
            assert_same!(
                lines("heroku-api-key", &input),
                [(uuid.clone(), start, 1, 1)],
                "assignment after {case}"
            );
        }
    }
}

// With all built-in rules, an assignment on the line after an empty value is
// never the secret of a finding that starts on the first line (#288).
#[test]
fn no_rule_reads_the_next_assignment_after_an_empty_value() {
    let engine = Engine::builder(default_config().clone()).build().unwrap();
    let value = body("Tq8vLm2Rk4pXw9", 21);
    for (case, first) in [
        ("double quotes", "TOKEN=\"\""),
        ("single quotes", "TOKEN=''"),
        ("no value", "TOKEN="),
        ("a colon", "token:"),
    ] {
        let input = format!("{first}\nAPI_KEY={value}\n");
        let findings = scan(&engine, input.as_bytes(), 0);
        assert!(!findings.is_empty(), "{case}");
        for finding in &findings {
            assert_eq!(finding.location().start_line(), 1, "{case}");
            assert!(finding.secret().as_bytes() == value.as_bytes(), "{case}");
        }
    }
}

// `generic-api-key` accepts a `str`, `&str` or `string` type annotation
// between the name and `=`, and a closing `]` after the name, as in a
// subscript assignment.
#[test]
fn generic_api_key_reads_typed_and_subscript_assignments() {
    let value = body("Tq8vLm2Rk4pXw9Zb7Nc3", 20);
    for (case, before) in [
        "const apiKey: string = \"",
        "export const API_TOKEN : string = '",
        "const API_KEY: &str = \"",
        "val apiKey: String = \"",
        "let apiKey: String = \"",
        "api_key: str = \"",
        "config[\"api_secret\"] = \"",
        "os.environ[\"API_TOKEN\"] = \"",
        "ENV['API_TOKEN'] ||= '",
        "$config['api_key'] = '",
        "config[:api_key] = \"",
        "config[api_key] = '",
        "params[:api_token] ||= \"",
        "headers[\"X-Api-Key\"]=\"",
        "API_KEY: STRING = \"",
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{before}{value}\";\n");
        assert_same!(
            lines("generic-api-key", &input),
            [(value.clone(), before.len(), 0, 0)],
            "case {case}"
        );
    }
    // Only `str`, `&str` and `string` are read as a type, with at most one
    // space or tab on each side. Longer annotations are not read.
    for (case, before) in [
        "pub static API_TOKEN: &'static str = \"",
        "private val apiKey: String? = \"",
        "api_key: Optional[str] = \"",
        "api_key: typing.Final[str] = \"",
        "API_KEY: Final = \"",
        "api_key: str | None = \"",
        "apiKey: string|undefined = \"",
        "api_key: OPTIONAL[STR] = \"",
        "const API_KEY:  &str = \"",
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{before}{value}\";\n");
        assert_same!(
            lines("generic-api-key", &input),
            [],
            "longer annotation, case {case}"
        );
    }
    // After a quoted subscript key, an unquoted value is read too.
    for (case, before) in ["settings[\"api_key\"] = ", "$config['api_token']="]
        .into_iter()
        .enumerate()
    {
        let input = format!("{before}{value};\n");
        assert_same!(
            lines("generic-api-key", &input),
            [(value.clone(), before.len(), 0, 0)],
            "quoted key, case {case}"
        );
    }
    // After a bare or symbol subscript key, only a quoted value is read. No
    // built-in rule reports these lines; the first is from the Linux kernel.
    let engine = Engine::builder(default_config().clone()).build().unwrap();
    for (case, input) in [
        "\t\tpRFCalibrateInfo->TxIQC_8723B[PATH_S1][IDX_0xC94][KEY] = rOFDM0_XCTxAFE;\n".to_owned(),
        format!("self._cache[cache_key] = {value}\n"),
        format!("config[:api_key] = {value}\n"),
        format!("config[api_key] ||= {value}\n"),
    ]
    .into_iter()
    .enumerate()
    {
        let reported = !scan(&engine, input.as_bytes(), 0).is_empty();
        assert!(!reported, "bare key, case {case}");
    }
    // Near misses: a declaration without a value, a type that is not a
    // string type, a call after the operator, and a hash-like name, which
    // the digest allowlist hides as in a plain assignment.
    let digest = body("0123456789abcdef", 32);
    for (case, input) in [
        "const apiKey: string;\n".to_owned(),
        "api_key: str\n".to_owned(),
        format!("token: Widget = {value}\n"),
        format!("let api_token: String = String::from(\"{value}\");\n"),
        format!("const TOKEN_MD5: &str = \"{digest}\";\n"),
        format!("ENV[\"TOKEN_SHA256\"] ||= \"{digest}\"\n"),
        format!("TOKEN_MD5 = \"{digest}\"\n"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_same!(lines("generic-api-key", &input), [], "case {case}");
    }
}

// The other keyword rules do not read typed and subscript assignments, so
// that their patterns stay short. With all rules, `generic-api-key` reports
// the token, and the provider rule still reads a plain assignment.
#[test]
fn keyword_rules_leave_typed_and_subscript_assignments_to_generic_api_key() {
    let engine = Engine::builder(default_config().clone()).build().unwrap();
    let token = body("q7m2z9v4l1c8r5s0n6b3x", 32);
    for (case, before) in [
        "const FASTLY_API_TOKEN: &str = \"",
        "fastlyApiToken: string = \"",
        "ENV[\"FASTLY_API_TOKEN\"] ||= \"",
        "config[:fastly_api_token] = \"",
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{before}{token}\"\n");
        assert_same!(lines("fastly-api-token", &input), [], "case {case}");
        let rules = scan(&engine, input.as_bytes(), 0)
            .iter()
            .map(|finding| {
                let secret = finding.secret().as_bytes() == token.as_bytes();
                (finding.rule_id().as_bytes().to_vec(), secret)
            })
            .collect::<Vec<_>>();
        assert_same!(
            rules,
            [(b"generic-api-key".to_vec(), true)],
            "all rules, case {case}"
        );
    }
    let input = format!("FASTLY_API_TOKEN = \"{token}\"\n");
    assert_same!(
        lines("fastly-api-token", &input),
        [(token.clone(), 20, 0, 0)],
        "plain assignment"
    );
}

// `doppler-api-token` (from the default rule text): `dp.`, then `pt.` and 43
// ASCII letters or digits, or `ct.`, `sa.`, `scim.`, `audit.` or `st.` with
// an optional lowercase config name of 2 to 35 bytes and a dot, and 40 to 44
// letters or digits. The prefix is case-sensitive and the body is not. The
// rule has no boundary, so the whole match is the secret.
#[test]
fn doppler_tokens_of_each_type_have_exact_spans() {
    let engine = single_rule("doppler-api-token");
    let alphabet = "Q7m2Z9v4L1c8R5s0N6b3X";
    for (kind, length) in [
        ("pt.", 43),
        ("ct.", 43),
        ("sa.", 40),
        ("scim.", 44),
        ("audit.", 43),
        ("st.", 43),
        ("st.prd.", 40),
        ("st.dev_personal.", 44),
        ("st.ci-42.", 43),
    ] {
        let secret = format!("dp.{kind}{}", body(alphabet, length));
        for (before, after) in [("DOPPLER_TOKEN=", "\n"), ("token: \"", "\""), ("x ", "")] {
            let input = format!("{before}{secret}{after}");
            let findings = scan(&engine, input.as_bytes(), 0);
            assert_eq!(findings.len(), 1, "{kind} {before}");
            assert_eq!(findings[0].secret().as_bytes(), secret.as_bytes(), "{kind}");
            let start = before.len();
            assert_eq!(
                findings[0].secret_range(),
                exact(start, start + secret.len()),
                "{kind}"
            );
            assert_eq!(
                findings[0].match_range(),
                exact(start, start + secret.len())
            );
        }
    }
}

#[test]
fn doppler_personal_tokens_keep_their_43_byte_body() {
    let engine = single_rule("doppler-api-token");
    // As before, a longer personal token body gives its first 43 bytes.
    let long = format!("dp.pt.{}", body("Q7m2Z9v4L1c8R5s0N6b3X", 44));
    let findings = scan(&engine, format!("x {long}\n").as_bytes(), 0);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].secret().as_bytes(), &long.as_bytes()[..49]);
    let short = format!("dp.pt.{}", body("Q7m2Z9v4L1c8R5s0N6b3X", 42));
    assert!(scan(&engine, format!("x {short}\n").as_bytes(), 0).is_empty());
}

#[test]
fn doppler_near_misses_are_not_reported() {
    let engine = single_rule("doppler-api-token");
    let alphabet = "Q7m2Z9v4L1c8R5s0N6b3X";
    for value in [
        // A type that Doppler does not issue.
        format!("dp.xt.{}", body(alphabet, 43)),
        // A short body, and a config name of one byte.
        format!("dp.ct.{}", body(alphabet, 39)),
        format!("dp.st.p.{}", body(alphabet, 43)),
        // An upper-case prefix or config name.
        format!("DP.CT.{}", body(alphabet, 43)),
        format!("dp.st.PRD.{}", body(alphabet, 43)),
        // A body byte outside letters and digits.
        format!("dp.sa.{}-{}", body(alphabet, 20), body(alphabet, 22)),
    ] {
        assert!(
            scan(&engine, format!("x {value}\n").as_bytes(), 0).is_empty(),
            "a Doppler near miss must not be reported"
        );
    }
    // The entropy check still rejects a repeated body.
    let repeated = format!("dp.ct.{}", "a".repeat(43));
    assert!(scan(&engine, format!("x {repeated}\n").as_bytes(), 0).is_empty());
}
