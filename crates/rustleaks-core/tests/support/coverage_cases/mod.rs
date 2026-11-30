//! The cases of the rule file coverage tests in `tests/rule_files/`.
//!
//! Each table file holds the cases of the test with the same name. A
//! [`Case`] gives an input, its path and decode depth, the number of findings
//! of its rule, and the [`Found`] records that the test checks. The expected
//! values were written from the rule sources, never from scanner output.
//! When a rule change alters an expected value, work out the new value from
//! the rule and edit the case.
//!
//! Inputs and expected texts are written in a small notation that [`text`]
//! decodes at run time, so that no line of these files holds a whole value
//! that looks like a credential:
//!
//! - `\\`, `\n`, `\r`, `\t` and `\0` are a backslash, LF, CR, tab and NUL.
//! - `\xNN` is the byte with hexadecimal value `NN`, also an invalid UTF-8
//!   byte. `\u{N}` is the Unicode character `N` in UTF-8.
//! - `\&` stands for nothing. It breaks runs of letters and digits, and
//!   other text that the self-scan would report.
//! - `\[pattern;count]` is `pattern` repeated `count` times.
//! - Every other character stands for itself.
//!
//! `benchmarks/comparison/harness/comparison_workloads/matrix.py` reads the
//! `&[Case]` tables for the scanner comparison. Keep them in this layout: one
//! case for each line, fields written as here.

#![allow(dead_code)]

pub mod additional_coverage;
pub mod association_coverage;
pub mod format_coverage;
pub mod remaining_verified_rules;
pub mod special_coverage;

use rustleaks_core::model::{ByteRange, Finding, FindingRange, Location, RequiredFinding};

/// The name of the byte Shannon entropy predicate.
pub const BYTE_SHANNON: &str = "byte-shannon-f64-v1";

/// Where an expected secret, match or line is in the input of its case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// The test does not check the range.
    Any,
    /// The finding has no byte range in the input, as for a decoded value.
    Unavailable,
    /// The only place in the input where the expected text occurs.
    Only,
    /// From this byte of the input, for the length of the expected text.
    Start(usize),
    /// This byte range of the input. The expected text is the input bytes in
    /// the range.
    Span(usize, usize),
}

/// An expected finding. Fields that are empty, [`At::Any`] or `None` are not
/// checked.
#[derive(Clone, Copy, Debug)]
pub struct Found {
    /// The rule ID. Empty means the rule of the case, and `*` any rule.
    pub rule: &'static str,
    /// The secret, unless `at` is a span.
    pub secret: &'static str,
    /// Where the secret is.
    pub at: At,
    /// The match, unless `match_at` is a span.
    pub matched: &'static str,
    /// Where the match is.
    pub match_at: At,
    /// The line, as a span of the input.
    pub line: At,
    /// The start line, end line, start column and end column.
    pub location: Option<[usize; 4]>,
    /// The required findings, in order.
    pub required: Option<&'static [Found]>,
}

/// A [`Found`] that checks nothing, for the fields that a record leaves out.
pub const FOUND: Found = Found {
    rule: "",
    secret: "",
    at: At::Any,
    matched: "",
    match_at: At::Any,
    line: At::Any,
    location: None,
    required: None,
};

/// A rule change that a case checks: with `field` removed from rule `rule`
/// (empty for the rule of the case), or only the allowlist regex `regex`
/// removed when it is not empty, the case has `count` findings.
#[derive(Clone, Copy, Debug)]
pub struct Control {
    pub rule: &'static str,
    pub field: &'static str,
    pub regex: &'static str,
    pub count: usize,
}

/// A rule case.
#[derive(Clone, Copy, Debug)]
pub struct Case {
    /// A stable name, unique in its table.
    pub name: &'static str,
    /// The rule whose findings the case counts.
    pub rule: &'static str,
    /// The input, in the notation of [`text`].
    pub input: &'static str,
    /// The file path of the input.
    pub path: &'static str,
    /// The decode depth of the scan.
    pub depth: usize,
    /// The number of findings of the rule.
    pub count: usize,
    /// The findings that the test checks, at most `count`.
    pub found: &'static [Found],
    /// What the shipped rules without the rules of the test report: `true`
    /// when they report the finding, `false` when they do not.
    pub before: &'static [(bool, Found)],
    /// Whether a finding of the shipped rules without the rules of the test
    /// overlaps the secret of the first expected finding.
    pub overlap_before: Option<bool>,
    /// The association graph of the case.
    pub graph: &'static str,
    /// A rule change and the number of findings that it gives.
    pub control: Option<Control>,
    /// The test also checks a stop word allowlist for the secret.
    pub custom_allowlist: bool,
    /// The test also checks finite budgets and target sizes.
    pub finite_budgets: bool,
    /// The test also checks the scan budgets of the case.
    pub budget: bool,
}

/// A [`Case`] with defaults, for the fields that a case leaves out.
pub const CASE: Case = Case {
    name: "",
    rule: "",
    input: "",
    path: "",
    depth: 0,
    count: 0,
    found: &[],
    before: &[],
    overlap_before: None,
    graph: "",
    control: None,
    custom_allowlist: false,
    finite_budgets: false,
    budget: false,
};

/// The bytes of a text in the notation that the module documentation
/// describes.
pub fn text(notation: &str) -> Vec<u8> {
    let mut out = Vec::new();
    decode_into(notation, true, &mut out);
    out
}

fn decode_into(notation: &str, repeats: bool, out: &mut Vec<u8>) {
    let mut rest = notation;
    while let Some(index) = rest.find('\\') {
        out.extend_from_slice(&rest.as_bytes()[..index]);
        let escape = &rest[index + 1..];
        let code = escape.chars().next().expect("escape at the end of a text");
        let mut consumed = 1;
        match code {
            '\\' => out.push(b'\\'),
            'n' => out.push(b'\n'),
            'r' => out.push(b'\r'),
            't' => out.push(b'\t'),
            '0' => out.push(0),
            '&' => {}
            'x' => {
                out.push(u8::from_str_radix(&escape[1..3], 16).expect("hexadecimal byte"));
                consumed = 3;
            }
            'u' => {
                let end = escape.find('}').expect("end of a Unicode escape");
                let value = u32::from_str_radix(&escape[2..end], 16).expect("Unicode value");
                let character = char::from_u32(value).expect("Unicode character");
                out.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                consumed = end + 1;
            }
            '[' if repeats => {
                let end = escape.find(']').expect("end of a repeat");
                let (pattern, count) = escape[1..end].rsplit_once(';').expect("repeat count");
                let mut once = Vec::new();
                decode_into(pattern, false, &mut once);
                for _ in 0..count.parse::<usize>().expect("repeat count") {
                    out.extend_from_slice(&once);
                }
                consumed = end + 1;
            }
            _ => panic!("unknown escape \\{code}"),
        }
        rest = &escape[consumed..];
    }
    out.extend_from_slice(rest.as_bytes());
}

impl Case {
    /// The input bytes.
    pub fn bytes(&self) -> Vec<u8> {
        text(self.input)
    }

    /// The expected values of the [`Found`] records.
    pub fn expected(&self) -> Vec<Expected> {
        let input = self.bytes();
        self.found
            .iter()
            .map(|record| record.expected(self.rule, &input))
            .collect()
    }

    /// The case rule, or `rules` for a case without a rule.
    pub fn rules<'a>(&'a self, rules: &[&'a str]) -> Vec<&'a str> {
        if self.rule.is_empty() {
            rules.to_vec()
        } else {
            vec![self.rule]
        }
    }
}

fn find_only(input: &[u8], value: &[u8]) -> usize {
    let mut positions = input
        .windows(value.len())
        .enumerate()
        .filter(|(_, window)| *window == value)
        .map(|(index, _)| index);
    let first = positions.next().expect("the expected text is in the input");
    assert!(
        positions.next().is_none(),
        "the expected text occurs more than once in the input"
    );
    first
}

fn exact(start: usize, end: usize) -> FindingRange {
    FindingRange::Exact(ByteRange::new(start, end).unwrap())
}

fn resolve(input: &[u8], value: &str, at: At) -> (Option<Vec<u8>>, Option<FindingRange>) {
    let value = (!value.is_empty()).then(|| text(value));
    match at {
        At::Any => (value, None),
        At::Unavailable => (value, Some(FindingRange::Unavailable)),
        At::Only => {
            let value = value.expect("an expected text for At::Only");
            let start = find_only(input, &value);
            let range = exact(start, start + value.len());
            (Some(value), Some(range))
        }
        At::Start(start) => {
            let value = value.expect("an expected text for At::Start");
            assert_eq!(&input[start..start + value.len()], value.as_slice());
            let range = exact(start, start + value.len());
            (Some(value), Some(range))
        }
        At::Span(start, end) => {
            assert!(value.is_none(), "a span gives the text");
            (Some(input[start..end].to_vec()), Some(exact(start, end)))
        }
    }
}

/// The values of a [`Found`] record for the input of its case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    /// The rule ID; `*` for any rule.
    pub rule: String,
    pub secret: Option<Vec<u8>>,
    pub secret_range: Option<FindingRange>,
    pub matched: Option<Vec<u8>>,
    pub match_range: Option<FindingRange>,
    pub line: Option<Vec<u8>>,
    /// The start line, end line, start column and end column.
    pub location: Option<[usize; 4]>,
    pub required: Option<Vec<Expected>>,
}

impl Found {
    /// The expected values for `input`, the input of a case with rule
    /// `case_rule`.
    pub fn expected(&self, case_rule: &str, input: &[u8]) -> Expected {
        let (secret, secret_range) = resolve(input, self.secret, self.at);
        let (matched, match_range) = resolve(input, self.matched, self.match_at);
        let line = match self.line {
            At::Any => None,
            At::Span(start, end) => Some(input[start..end].to_vec()),
            other => panic!("a line is a span, not {other:?}"),
        };
        Expected {
            rule: if self.rule.is_empty() {
                case_rule.to_owned()
            } else {
                self.rule.to_owned()
            },
            secret,
            secret_range,
            matched,
            match_range,
            line,
            location: self.location,
            required: self.required.map(|records| {
                records
                    .iter()
                    .map(|record| record.expected(case_rule, input))
                    .collect()
            }),
        }
    }
}

/// The fields of a finding or a required finding that a [`Found`] record
/// checks.
pub trait Reported {
    fn rule_id(&self) -> &[u8];
    fn secret(&self) -> &[u8];
    fn secret_range(&self) -> FindingRange;
    fn match_text(&self) -> &[u8];
    fn match_range(&self) -> FindingRange;
    fn line(&self) -> &[u8];
    fn location(&self) -> Location;
    fn required(&self) -> &[RequiredFinding];
}

impl Reported for Finding {
    fn rule_id(&self) -> &[u8] {
        Finding::rule_id(self).as_bytes()
    }
    fn secret(&self) -> &[u8] {
        Finding::secret(self).as_bytes()
    }
    fn secret_range(&self) -> FindingRange {
        Finding::secret_range(self)
    }
    fn match_text(&self) -> &[u8] {
        Finding::match_text(self).as_bytes()
    }
    fn match_range(&self) -> FindingRange {
        Finding::match_range(self)
    }
    fn line(&self) -> &[u8] {
        Finding::line(self).as_bytes()
    }
    fn location(&self) -> Location {
        Finding::location(self)
    }
    fn required(&self) -> &[RequiredFinding] {
        self.required_findings()
    }
}

impl Reported for RequiredFinding {
    fn rule_id(&self) -> &[u8] {
        RequiredFinding::rule_id(self).as_bytes()
    }
    fn secret(&self) -> &[u8] {
        RequiredFinding::secret(self).as_bytes()
    }
    fn secret_range(&self) -> FindingRange {
        RequiredFinding::secret_range(self)
    }
    fn match_text(&self) -> &[u8] {
        RequiredFinding::match_text(self).as_bytes()
    }
    fn match_range(&self) -> FindingRange {
        RequiredFinding::match_range(self)
    }
    fn line(&self) -> &[u8] {
        RequiredFinding::line(self).as_bytes()
    }
    fn location(&self) -> Location {
        RequiredFinding::location(self)
    }
    fn required(&self) -> &[RequiredFinding] {
        &[]
    }
}

impl Expected {
    /// Whether `finding` has every value that this record states.
    pub fn matches(&self, finding: &impl Reported) -> bool {
        (self.rule == "*" || finding.rule_id() == self.rule.as_bytes())
            && self
                .secret
                .as_ref()
                .is_none_or(|secret| finding.secret() == secret.as_slice())
            && self
                .secret_range
                .is_none_or(|range| finding.secret_range() == range)
            && self
                .matched
                .as_ref()
                .is_none_or(|matched| finding.match_text() == matched.as_slice())
            && self
                .match_range
                .is_none_or(|range| finding.match_range() == range)
            && self
                .line
                .as_ref()
                .is_none_or(|line| finding.line() == line.as_slice())
            && self.location.is_none_or(|location| {
                let actual = finding.location();
                location
                    == [
                        actual.start_line(),
                        actual.end_line(),
                        actual.start_column(),
                        actual.end_column(),
                    ]
            })
            && self.required.as_ref().is_none_or(|required| {
                required.len() == finding.required().len()
                    && required
                        .iter()
                        .zip(finding.required())
                        .all(|(expected, actual)| expected.matches(actual))
            })
    }
}

/// Requires that the findings of `rules` number `case.count` and that each
/// [`Found`] record of the case matches a different one of them.
pub fn assert_found(case: &Case, rules: &[&str], findings: &[Finding]) {
    let name = format!("{} {}", case.rule, case.name);
    assert_expected(&name, rules, case.count, &case.expected(), findings);
}

/// Requires that the findings of `rules` number `count` and that each record
/// of `expected` matches a different one of them.
pub fn assert_expected(
    name: &str,
    rules: &[&str],
    count: usize,
    expected: &[Expected],
    findings: &[Finding],
) {
    let mut actual: Vec<&Finding> = findings
        .iter()
        .filter(|finding| {
            rules
                .iter()
                .any(|rule| finding.rule_id().as_bytes() == rule.as_bytes())
        })
        .collect();
    assert_eq!(actual.len(), count, "{name}");
    for record in expected {
        let index = actual
            .iter()
            .position(|finding| record.matches(*finding))
            .unwrap_or_else(|| panic!("{name}: no finding matches {record:?} in {actual:?}"));
        actual.remove(index);
    }
}

/// Whether `findings` holds a finding that matches `record`.
pub fn reports(case: &Case, record: &Found, findings: &[Finding]) -> bool {
    let expected = record.expected(case.rule, &case.bytes());
    findings.iter().any(|finding| expected.matches(finding))
}
