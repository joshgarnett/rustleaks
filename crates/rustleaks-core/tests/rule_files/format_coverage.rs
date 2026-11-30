//! Cases for the credential format rules, with the cases in
//! `support/coverage_cases/format_coverage.rs`.
#![forbid(unsafe_code)]
#![allow(missing_docs)]

use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustleaks_core::model::{ByteRange, Finding, FindingRange, Fragment, Location, ScanOptions};
use rustleaks_core::{Engine, ScanBudget, ScanControl};

use super::coverage_cases::format_coverage::{CASES, ENTROPY, KEYWORDS, PRIMARY};
use super::coverage_cases::{Case, Expected, assert_found, reports};
use super::native_harness::{
    allowlisted_engine, assert_budgets_stop, assert_global_allowlists, exact_pattern, for_rule,
    fragment, rule_tables, scan, scan_case, shipped, shipped_config, smallest_budgets,
    within_target_size, without_rules,
};

use super::rule_scan::cycle;

fn primary_ids() -> Vec<&'static str> {
    PRIMARY.iter().map(|case| case.rule).collect()
}

fn selected() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| super::native_harness::selected(primary_ids()))
}

/// The shipped rules without this file's primary rules.
fn without_primary_rules() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| without_rules(primary_ids()))
}

fn range(start: usize, end: usize) -> FindingRange {
    FindingRange::Exact(ByteRange::new(start, end).unwrap())
}

/// The first expected finding of a primary case.
fn primary_finding(case: &Case) -> Expected {
    case.found[0].expected(case.rule, &case.bytes())
}

/// The secret and its range of the first expected finding of `case`.
fn secret(case: &Case) -> (Vec<u8>, [usize; 2]) {
    let expected = primary_finding(case);
    let FindingRange::Exact(span) = expected.secret_range.unwrap() else {
        panic!("{} has no secret range", case.name);
    };
    (expected.secret.unwrap(), [span.start(), span.end()])
}

/// Reviewed `(drop, keep)` rule pairs of the provider rule file's
/// `[[overlaps]]` that these cases reach: when both rules report the same
/// secret at the same range, only the `keep` finding is reported.
const REPLACED: &[(&str, &str)] = &[("jwt", "rustleaks.monday-api-token")];

/// Checks a finding of another rule that the shipped rules without this
/// file's rules report, with the shipped rules. When the case rule reports
/// the same secret at the same range and a reviewed overlap names the pair,
/// the other rule's finding must be gone instead.
fn assert_other_rule_after(case: &Case, other: &Expected, findings: &[Finding]) {
    let same = |finding: &&Finding| {
        Some(finding.secret().as_bytes()) == other.secret.as_deref()
            && Some(finding.secret_range()) == other.secret_range
    };
    if REPLACED.contains(&(other.rule.as_str(), case.rule))
        && for_rule(findings, case.rule).iter().any(same)
    {
        assert!(
            !for_rule(findings, &other.rule).iter().any(same),
            "replaced prior occurrence remains: {}",
            case.name
        );
    } else {
        assert!(
            findings.iter().any(|finding| other.matches(finding)),
            "prior occurrence remains: {}",
            case.name
        );
    }
}

#[test]
fn primary_formats_and_every_family_case_are_executable() {
    assert_eq!(PRIMARY.len(), 27);
    for case in PRIMARY.iter().chain(CASES) {
        assert_found(case, &[case.rule], &scan_case(selected(), case));
    }
}

#[test]
fn shipped_rules_report_each_format_and_keep_what_other_rules_find() {
    for case in PRIMARY
        .iter()
        .chain(CASES)
        .filter(|case| !case.before.is_empty() || case.overlap_before.is_some())
    {
        let prior = scan_case(without_primary_rules(), case);
        if let Some(overlap_before) = case.overlap_before {
            let (_, [start, end]) = secret(case);
            let overlap = prior.iter().any(|finding| match finding.secret_range() {
                FindingRange::Exact(span) => span.start() < end && start < span.end(),
                FindingRange::Unavailable => false,
            });
            assert_eq!(overlap, overlap_before, "{}", case.name);
        }
        for (present, record) in case.before {
            assert_eq!(reports(case, record, &prior), *present, "{}", case.name);
        }
        let after = scan_case(shipped(), case);
        assert_found(case, &[case.rule], &after);
        for (_, record) in case.before.iter().filter(|(_, record)| record.rule != "*") {
            assert_other_rule_after(case, &record.expected(case.rule, &case.bytes()), &after);
        }
    }
}

#[test]
fn native_entropy_tuples_are_retained() {
    assert_eq!(ENTROPY.len(), 17);
    for (rule, algorithm, reject, threshold) in ENTROPY {
        assert_eq!(
            shipped_config().rule(rule).unwrap().native_entropy(),
            Some((*algorithm, *reject, *threshold))
        );
    }
}

fn engine_with_local_allowlist(allowlist: &toml::Value) -> Engine {
    let ids = primary_ids();
    allowlisted_engine(&rule_tables(&ids), allowlist, &ids)
}

#[test]
fn native_local_allowlist_targets_stopwords_commits_and_marker_controls_hold() {
    for target in ["secret", "match", "line"] {
        let mut table = toml::Table::new();
        table.insert("regexTarget".into(), toml::Value::String(target.into()));
        table.insert(
            "regexes".into(),
            toml::Value::Array(vec![toml::Value::String(".".into())]),
        );
        let engine = engine_with_local_allowlist(&toml::Value::Table(table));
        for case in PRIMARY {
            assert!(scan_case(&engine, case).is_empty());
        }
    }
    let mut table = toml::Table::new();
    table.insert(
        "stopwords".into(),
        toml::Value::Array(
            PRIMARY
                .iter()
                .map(|case| {
                    let secret = String::from_utf8(secret(case).0).unwrap();
                    let middle = secret.len() / 2;
                    toml::Value::String(secret[middle..middle + 4].to_ascii_uppercase())
                })
                .collect(),
        ),
    );
    let engine = engine_with_local_allowlist(&toml::Value::Table(table));
    for case in PRIMARY {
        assert!(scan_case(&engine, case).is_empty());
    }
    let engine = engine_with_local_allowlist(
        &toml::from_str("commits=['synthetic-format-commit']").unwrap(),
    );
    for case in PRIMARY {
        let input = case.bytes();
        for (commit, count) in [
            ("synthetic-format-commit", 0),
            ("synthetic-format-neighbor", 1),
        ] {
            let fragment = Fragment::builder(input.as_slice())
                .start_line(0)
                .file_path(case.path)
                .commit(commit)
                .build();
            let outcome = engine.scan_fragment(&fragment, &ScanOptions::default());
            assert!(outcome.is_complete());
            assert_eq!(
                for_rule(outcome.findings(), case.rule).len(),
                count,
                "{}",
                case.name
            );
        }
        let mut marked = input;
        marked.extend_from_slice(b" # rustleaks:allow");
        let fragment = fragment(&marked, case.path);
        assert!(
            selected()
                .scan_fragment(&fragment, &ScanOptions::default())
                .findings()
                .is_empty()
        );
        let enabled = selected().scan_fragment(
            &fragment,
            &ScanOptions::builder().honor_allow_markers(false).build(),
        );
        assert!(enabled.is_complete());
        assert_found(case, &[case.rule], enabled.findings());
    }
}

#[test]
fn native_exact_match_allowlists_do_not_confuse_secret_with_context() {
    for case in PRIMARY {
        let expected = primary_finding(case);
        for (value, count) in [
            (expected.matched.as_ref().unwrap(), 0),
            (
                expected.secret.as_ref().unwrap(),
                usize::from(expected.match_range != expected.secret_range),
            ),
        ] {
            let mut table = toml::Table::new();
            table.insert("regexTarget".into(), toml::Value::String("match".into()));
            table.insert(
                "regexes".into(),
                toml::Value::Array(vec![toml::Value::String(exact_pattern(value))]),
            );
            let engine = engine_with_local_allowlist(&toml::Value::Table(table));
            assert_eq!(
                for_rule(&scan_case(&engine, case), case.rule).len(),
                count,
                "{}",
                case.name
            );
        }
    }
}

#[test]
fn custom_global_target_rules_and_commit_allowlists_have_positive_controls() {
    // Rule files prohibit adding global predicates. This custom-config
    // control uses the same lexical rules and local filters with entropy
    // removed, isolating global allowlist semantics. Native entropy and all
    // native primary outcomes are checked independently above.
    for case in PRIMARY {
        let mut rule = rule_tables(&[case.rule]).remove(0);
        rule.as_table_mut().unwrap().remove("entropy");
        assert_global_allowlists(&rule, case, &secret(case).0, "format");
    }
}

#[test]
fn ascii_secret_fields_reject_unicode_casefold_digits_and_invalid_bytes() {
    for case in PRIMARY {
        let original = case.bytes();
        let (_, [start, end]) = secret(case);
        for replacement in [
            "ſ".as_bytes(),
            "\u{212a}".as_bytes(),
            "١".as_bytes(),
            &[0xff],
        ] {
            // The exact authored capture determines the field, never a global
            // search for a possibly repeated substring elsewhere in the input.
            let index = start + (end - start) / 2;
            let mut input = original[..index].to_vec();
            input.extend_from_slice(replacement);
            input.extend_from_slice(&original[index + 1..]);
            assert!(
                for_rule(&scan(selected(), &input, case.path), case.rule).is_empty(),
                "{} {replacement:?}",
                case.name
            );
        }
    }
}

#[test]
fn every_format_obeys_explicit_resource_limits_and_exact_target_size() {
    for case in PRIMARY {
        let input = case.bytes();
        let fragment = fragment(&input, case.path);
        assert_budgets_stop(
            selected(),
            &fragment,
            &ScanOptions::default(),
            &smallest_budgets(),
            case.name,
        );
        for (size, count) in [(input.len() - 1, 0), (input.len(), 1)] {
            assert_eq!(
                for_rule(&within_target_size(selected(), &fragment, size), case.rule).len(),
                count,
                "{}",
                case.name
            );
        }
    }
}

#[test]
fn repeated_formats_keep_all_exact_ranges_and_bounded_work_stops() {
    for case in PRIMARY {
        let original = case.bytes();
        let mut input = Vec::new();
        for _ in 0..128 {
            input.extend_from_slice(&original);
            input.push(b'\n');
        }
        let engine = super::native_harness::selected([case.rule]);
        let all = scan(&engine, &input, case.path);
        let findings = for_rule(&all, case.rule);
        assert_eq!(findings.len(), 128, "{}", case.name);
        let (secret, [start, end]) = secret(case);
        for index in 0..128 {
            let offset = index * (original.len() + 1);
            assert!(
                findings.iter().any(|finding| finding.secret_range()
                    == range(start + offset, end + offset)
                    && finding.secret().as_bytes() == secret),
                "{} {index}",
                case.name
            );
        }
        let result = engine.scan_fragment_controlled(
            &Fragment::builder(input).start_line(0).build(),
            &ScanOptions::default(),
            &ScanControl::unlimited().with_budget(ScanBudget::unlimited().max_work_units(1)),
        );
        assert!(!result.is_complete(), "{}", case.name);
    }
}

fn repeated(length: usize) -> String {
    cycle("H7q2M9v4R1x8B5n3T6z0DkWcYpSgJfUa", length)
}

fn primary_case(rule: &str) -> &'static Case {
    PRIMARY
        .iter()
        .find(|case| case.rule == rule)
        .unwrap_or_else(|| panic!("no primary case {rule}"))
}

#[test]
fn unbounded_gitlab_tokens_and_hcp_whitespace_keep_exact_bytes_and_limits() {
    for length in [8_192, 262_144] {
        let token = repeated(length);
        let prefix = "incoming+project-123-";
        let input = format!("{prefix}{token}-issue@");
        let hcp_secret =
            String::from_utf8(secret(primary_case("rustleaks.hcp-client-secret")).0).unwrap();
        let hcp_prefix = format!(
            "HCP_CLIENT_SECRET{}=",
            " \t\r\x0c".chars().cycle().take(length).collect::<String>()
        );
        let hcp = format!("{hcp_prefix}{hcp_secret},");
        for (rule, input, secret, start) in [
            (
                "rustleaks.gitlab-incoming-mail-address-token",
                input.as_str(),
                token.as_str(),
                prefix.len(),
            ),
            (
                "rustleaks.hcp-client-secret",
                hcp.as_str(),
                hcp_secret.as_str(),
                hcp_prefix.len(),
            ),
        ] {
            let engine = super::native_harness::selected([rule]);
            let findings = scan(&engine, input.as_bytes(), "credentials.txt");
            assert_eq!(findings.len(), 1, "{rule} {length}");
            assert_eq!(findings[0].secret().as_bytes(), secret.as_bytes());
            assert_eq!(
                findings[0].secret_range(),
                range(start, start + secret.len())
            );
            assert_budgets_stop(
                &engine,
                &Fragment::builder(input.as_bytes()).start_line(0).build(),
                &ScanOptions::default(),
                &[
                    ScanBudget::unlimited().max_finding_payload_bytes(1_024),
                    ScanBudget::unlimited().max_work_units(0),
                ],
                &format!("{rule} {length}"),
            );
        }
    }
}

#[test]
fn base64_and_nested_base64_preserve_source_projection_and_exact_decoded_secrets() {
    for case in PRIMARY {
        let expected = primary_finding(case);
        let original = case.bytes();
        for depth in [1, 2] {
            let mut encoded = original.clone();
            for _ in 0..depth {
                encoded = STANDARD.encode(encoded).into_bytes();
            }
            let fragment = fragment(&encoded, case.path);
            let outcome = selected().scan_fragment(
                &fragment,
                &ScanOptions::builder().max_decode_depth(depth).build(),
            );
            assert!(outcome.is_complete());
            let findings = for_rule(outcome.findings(), case.rule);
            assert_eq!(findings.len(), 1, "{} depth {depth}", case.name);
            assert_eq!(
                Some(findings[0].secret().as_bytes()),
                expected.secret.as_deref()
            );
            assert_eq!(
                Some(findings[0].match_text().as_bytes()),
                expected.matched.as_deref()
            );
            assert_eq!(findings[0].secret_range(), FindingRange::Unavailable);
            assert_eq!(findings[0].match_range(), FindingRange::Unavailable);
            assert_eq!(
                findings[0].location(),
                Location::new(0, 0, 1, encoded.len()).unwrap()
            );
            let shallow = selected().scan_fragment(
                &fragment,
                &ScanOptions::builder().max_decode_depth(depth - 1).build(),
            );
            assert!(shallow.is_complete());
            assert!(for_rule(shallow.findings(), case.rule).is_empty());
        }
    }
}

#[test]
fn one_shipped_engine_keeps_primary_and_negative_cases_across_threads() {
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..16 {
                    for case in PRIMARY
                        .iter()
                        .chain(CASES.iter().filter(|case| case.count == 0))
                    {
                        assert_found(case, &[case.rule], &scan_case(shipped(), case));
                    }
                }
            });
        }
    });
}

#[test]
fn source_context_case_whitespace_and_numeric_fields_remain_ascii() {
    for (id, label) in [
        ("rustleaks.datadog-api-key", "datadog"),
        ("rustleaks.datadog-application-key-delimiter", "datadog"),
        ("rustleaks.etsy-open-api-key", "etsy"),
        ("rustleaks.gocardless-api-token-delimiter", "gocardless"),
        ("rustleaks.monday-api-token", "monday"),
    ] {
        let case = primary_case(id);
        let (secret, [_, end]) = secret(case);
        let secret = String::from_utf8(secret).unwrap();
        let original = case.bytes();
        let suffix = std::str::from_utf8(&original[end..]).unwrap();
        for whitespace in [" ", "\t", "\n", "\r", "\x0b", "\x0c"] {
            let input = format!(
                "{}={whitespace}{secret}{suffix}",
                label.to_ascii_uppercase()
            );
            assert_eq!(
                for_rule(&scan(selected(), input.as_bytes(), case.path), id).len(),
                1,
                "{id} {whitespace:?}"
            );
        }
        let input = format!("{label}=\u{a0}{secret}{suffix}");
        assert!(
            for_rule(&scan(selected(), input.as_bytes(), case.path), id).is_empty(),
            "{id}"
        );
        for (index, _) in label.bytes().enumerate().filter(|(_, byte)| *byte == b's') {
            let input = format!(
                "{}ſ{} = {secret}{suffix}",
                &label[..index],
                &label[index + 1..]
            );
            assert!(
                for_rule(&scan(selected(), input.as_bytes(), case.path), id).is_empty(),
                "{id}"
            );
        }
    }
    let case = primary_case("rustleaks.hcp-client-secret");
    let secret = String::from_utf8(secret(case).0).unwrap();
    for label in ["HCP_CLIENT_SECRET", "hcp_client_secret"] {
        for whitespace in [" ", "\t", "\n", "\r", "\x0c"] {
            let input = format!("{label}{whitespace}={whitespace}{secret},");
            assert_eq!(
                for_rule(&scan(selected(), input.as_bytes(), case.path), case.rule).len(),
                1
            );
        }
        for whitespace in ["\x0b", "\u{a0}"] {
            let input = format!("{label}{whitespace}={secret},");
            assert!(for_rule(&scan(selected(), input.as_bytes(), case.path), case.rule).is_empty());
        }
    }
    for (id, input) in [
        (
            "rustleaks.databricks-api-token-delimiter",
            format!("dapi{}-١\\\"", "a7f2b9e4c1d80563".repeat(2)),
        ),
        (
            "rustleaks.gitlab-incoming-mail-address-token",
            format!("incoming+project-١23-{}-issue@", repeated(20)),
        ),
        (
            "rustleaks.slack-config-refresh-token-147",
            format!("xoxe-١-{};", repeated(147)),
        ),
    ] {
        assert!(
            for_rule(&scan(selected(), input.as_bytes(), "credentials.txt"), id).is_empty(),
            "{id}"
        );
    }
}

#[test]
fn ordinary_grafana_keys_keep_one_default_rule_finding() {
    let secret = format!("eyJrIjoi{}", repeated(80));
    let input = format!("xx {secret};");
    let expected = range(3, 3 + secret.len());
    for engine in [without_primary_rules(), shipped()] {
        let all = scan(engine, input.as_bytes(), "credentials.txt");
        let prior = for_rule(&all, "grafana-api-key");
        assert_eq!(prior.len(), 1);
        assert_eq!(prior[0].secret().as_bytes(), secret.as_bytes());
        assert_eq!(prior[0].secret_range(), expected);
    }
    // The Base64 rule accepts the same key, and a reviewed overlap keeps only
    // the default rule's finding.
    let all = scan(shipped(), input.as_bytes(), "credentials.txt");
    assert!(for_rule(&all, "rustleaks.grafana-api-key-base64").is_empty());
    // A body with `+` is outside the default rule, so the Base64 rule reports.
    let plus = format!("eyJrIjoi{}+{}", repeated(40), repeated(39));
    let all = scan(
        shipped(),
        format!("xx {plus};").as_bytes(),
        "credentials.txt",
    );
    assert!(for_rule(&all, "grafana-api-key").is_empty());
    let added = for_rule(&all, "rustleaks.grafana-api-key-base64");
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].secret().as_bytes(), plus.as_bytes());
    assert_eq!(added[0].secret_range(), range(3, 3 + plus.len()));
}

#[test]
fn rule_selection_retains_source_keywords_and_standalone_secret_roles() {
    for (id, keywords) in KEYWORDS {
        let expected: Vec<_> = keywords
            .iter()
            .map(|word| word.to_ascii_lowercase())
            .collect();
        assert_eq!(selected().config().rule(id).unwrap().keywords(), expected);
        assert!(
            selected()
                .config()
                .rule(id)
                .unwrap()
                .required_rules()
                .is_empty()
        );
        // Keyword-only context must not manufacture a credential finding.
        let input = expected.join(" ");
        assert!(for_rule(&scan(selected(), input.as_bytes(), "credentials.txt"), id).is_empty());
    }
}
