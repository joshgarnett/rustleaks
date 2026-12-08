//! Cases for rules in `rustleaks-providers-v1.toml` and
//! `rustleaks-connections-v1.toml`, with the cases in
//! `support/coverage_cases/additional_coverage.rs`.
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use rustleaks_core::model::{ByteRange, FindingRange, Fragment, ScanOptions};
use rustleaks_core::{Engine, ScanBudget};

use super::coverage_cases::additional_coverage::{CASES, PRIMARY};
use super::coverage_cases::{Case, assert_found, reports};
use super::native_harness::{
    allowlisted_engine, assert_budgets_stop, for_rule, fragment, rule_tables, scan, scan_case,
    shipped, shipped_config, smallest_budgets, within_target_size, without_rules,
};

use super::rule_scan::cycle as repeated;

fn primary_ids() -> Vec<&'static str> {
    PRIMARY.iter().map(|case| case.rule).collect()
}

fn selected() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| super::native_harness::selected(primary_ids()))
}

// The shipped rules without this file's primary rules.
fn without_primary_rules() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| without_rules(primary_ids()))
}

fn range(start: usize, end: usize) -> FindingRange {
    FindingRange::Exact(ByteRange::new(start, end).unwrap())
}

/// The secret and its range of the first expected finding of `case`.
fn secret(case: &Case) -> (Vec<u8>, [usize; 2]) {
    let expected = case.found[0].expected(case.rule, &case.bytes());
    let FindingRange::Exact(span) = expected.secret_range.unwrap() else {
        panic!("{} has no secret range", case.rule);
    };
    (expected.secret.unwrap(), [span.start(), span.end()])
}

#[test]
fn primary_cases_have_their_exact_finding() {
    assert_eq!(PRIMARY.len(), 105);
    for case in PRIMARY {
        assert_found(case, &[case.rule], &scan_case(selected(), case));
    }
}

#[test]
fn near_misses_filters_bounds_paths_and_byte_scopes_hold() {
    for case in CASES {
        assert_found(case, &[case.rule], &scan_case(selected(), case));
    }
}

/// `rustleaks.openrouter-api-key` requires the key to end at a quote or
/// backtick (escaped or not), a byte from tab to carriage return, a space,
/// `;`, a `\n` or `\r` escape, or the end of input. A comma is not in that
/// set, so its `delimiter-5` case has no finding of that rule. The shipped
/// rule `rustleaks.openrouter-api-key-boundary` matches the key followed by a
/// comma and reports it once.
#[test]
fn shipped_boundary_rule_reports_the_openrouter_key_before_a_comma() {
    let case = CASES
        .iter()
        .find(|case| case.rule == "rustleaks.openrouter-api-key" && case.name == "delimiter-5")
        .expect("case rustleaks.openrouter-api-key delimiter-5");
    let input = case.bytes();
    // The input is `xx `, the 73-byte key and `,`.
    assert_eq!(input.len(), 77);
    let findings = scan(shipped(), &input, case.path);
    assert!(for_rule(&findings, case.rule).is_empty());
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].rule_id().as_bytes(),
        b"rustleaks.openrouter-api-key-boundary"
    );
    assert_eq!(findings[0].secret().as_bytes(), &input[3..76]);
    assert_eq!(findings[0].secret_range(), range(3, 76));
    assert_eq!(findings[0].match_range(), range(3, 77));
}

/// `rustleaks.ibm-cloud-user-api-key` reads a value after `ibm`, `ibmcloud`
/// or `bx` only when the byte before that word is not an ASCII letter or
/// digit, or after `Ibm` or `IBM` that follows an ASCII lowercase letter or
/// digit, as in a camelCase name. When that byte is `_`, a lowercase letter
/// or a digit, the match starts with it.
#[test]
fn ibm_cloud_names_do_not_start_inside_a_word() {
    const RULE: &str = "rustleaks.ibm-cloud-user-api-key";
    let value = repeated("Q7m2Z9v4L1c8R5s0N6b3X2k4H3k8P1w6", 44);
    // The rule's keyword is `ibm`, so each file says it on its first line.
    let first = "# Keys for IBM Cloud.\n";
    // The text before the value, the text after it, and the offset of the
    // match in the text before.
    for (before, after, start) in [
        ("IBMCLOUD_API_KEY=", "", 0),
        ("export IBMCLOUD_API_KEY=\"", "\"", 7),
        ("TF_VAR_ibmcloud_api_key=", "", 6),
        ("ibmcloud_api_key = \"", "\"", 0),
        ("IBM_API_KEY: ", "", 0),
        ("ibm-api-key: '", "'", 0),
        ("ibmApiKey: \"", "\"", 0),
        ("IBMCLOUD_APIKEY=", "", 0),
        ("\"ibm_cloud_api_key\": \"", "\"", 1),
        ("ibm.cloud.apikey=", "", 0),
        ("bx_api_key=", "", 0),
        ("BX_APIKEY=", "", 0),
        ("bx: ", "", 0),
        ("BX = \"", "\"", 0),
        ("ibmcloud login --apikey=", "", 0),
        ("MY_IBM_KEY=", "", 2),
        ("my-bx-key=", "", 3),
        // camelCase names.
        ("defaultIbmCloudApiKey: \"", "\"", 6),
        ("myIBMKey=", "", 1),
        ("ibmCloudApiKey: \"", "\"", 0),
        ("myIbmApiKey=", "", 1),
        ("v2IBM_KEY=", "", 1),
        // A non-ASCII letter is not an ASCII letter.
        ("\u{e9}ibm_key=", "", 2),
    ] {
        let input = format!("{first}{before}{value}{after}\n");
        let findings = scan(shipped(), input.as_bytes(), "config.env");
        let found = for_rule(&findings, RULE);
        assert_eq!(found.len(), 1, "{before}");
        let at = first.len() + before.len();
        assert_eq!(
            found[0].secret_range(),
            range(at, at + value.len()),
            "{before}"
        );
        let matched = found[0].match_range().exact().unwrap();
        assert_eq!(matched.start(), first.len() + start, "{before}");
    }
    // At the start of the input.
    let input = format!("ibm_api_key={value}");
    let findings = scan(shipped(), input.as_bytes(), "config.env");
    let found = for_rule(&findings, RULE);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].secret_range(), range(12, input.len()));
    assert_eq!(found[0].match_range(), range(0, input.len()));
    // After an ASCII letter or digit, `ibm` and `bx` do not start a name,
    // apart from the camelCase forms above. A name that is too long after
    // `IBM` is not read through the `BX` inside a later word either.
    for before in [
        "myibmkey=",
        "xbx_key=",
        "abx = \"",
        "MYIBM: ",
        "2bx=",
        "v2ibmcloud_key='",
        "myBxKey=",
        "MyIBmKey=",
        "IBM_CLOUD_PROD_SBX_API_KEY=",
    ] {
        let input = format!("{first}{before}{value}\"\n");
        let findings = scan(shipped(), input.as_bytes(), "config.env");
        assert!(for_rule(&findings, RULE).is_empty(), "{before}");
    }
    // So a `bx` inside a random value in a list does not make the next value
    // a key.
    let inner = format!(
        "{}bx{}",
        repeated("N6b3X2k4H3k8P1w6Q7m2Z9v4L1c8R5s0", 30),
        repeated("H3k8P1w6", 12)
    );
    let list = format!("{{\"vendor\": \"IBM\", \"samples\": [\"{inner}\", \"{value}\"]}}\n");
    let findings = scan(shipped(), list.as_bytes(), "samples.json");
    assert!(for_rule(&findings, RULE).is_empty());
}

#[test]
fn shipped_rules_report_each_case_and_record_what_other_rules_find() {
    for case in PRIMARY
        .iter()
        .chain(CASES)
        .filter(|case| !case.before.is_empty())
    {
        let prior = scan_case(without_primary_rules(), case);
        for (present, record) in case.before {
            assert_eq!(
                reports(case, record, &prior),
                *present,
                "{} {} before",
                case.rule,
                case.name
            );
        }
        assert_found(case, &[case.rule], &scan_case(shipped(), case));
    }
}

#[test]
fn every_primary_rule_retains_invalid_prefix_bytes_and_exact_secret_ranges() {
    for case in PRIMARY {
        let (secret, [start, end]) = secret(case);
        let mut input = vec![0xff, b' '];
        input.extend_from_slice(&case.bytes());
        let findings = scan(selected(), &input, case.path);
        let findings = for_rule(&findings, case.rule);
        assert_eq!(findings.len(), 1, "{}", case.rule);
        assert_eq!(
            findings[0].secret_range(),
            range(start + 2, end + 2),
            "{}",
            case.rule
        );
        assert_eq!(findings[0].secret().as_bytes(), secret, "{}", case.rule);
    }
}

#[test]
fn selected_ascii_secrets_never_expand_into_unicode_or_invalid_bytes() {
    for case in PRIMARY {
        let original = case.bytes();
        // The unchanged input has a finding, so the loop below checks the
        // rule and not an input that it never matches.
        assert!(
            !for_rule(&scan(selected(), &original, case.path), case.rule).is_empty(),
            "{}",
            case.rule
        );
        let (_, [start, end]) = secret(case);
        let offset = start + (end - start) / 2;
        for replacement in [
            "é".as_bytes(),
            "ſ".as_bytes(),
            "\u{212a}".as_bytes(),
            &[0xff],
        ] {
            let mut input = original[..offset].to_vec();
            input.extend_from_slice(replacement);
            input.extend_from_slice(&original[offset + 1..]);
            // A changed input may have no finding of the rule. Some rules
            // still match a shorter ASCII prefix of the secret. Any finding
            // must hold only ASCII bytes.
            for finding in for_rule(&scan(selected(), &input, case.path), case.rule) {
                assert!(finding.secret().as_bytes().is_ascii(), "{}", case.rule);
            }
        }
    }
}

fn engine_with_allowlist(allowlist: &toml::Value) -> Engine {
    let ids = primary_ids();
    allowlisted_engine(&rule_tables(&ids), allowlist, &ids)
}

#[test]
fn native_rule_allowlists_and_inherited_global_policy_remain_effective() {
    for specification in [
        "regexTarget='secret'\nregexes=['.']",
        "regexTarget='match'\nregexes=['.']",
        "regexTarget='line'\nregexes=['.']",
        "commits=['synthetic-additional-coverage']",
        "paths=['.']",
    ] {
        let engine = engine_with_allowlist(&toml::from_str(specification).unwrap());
        for case in PRIMARY {
            let input = case.bytes();
            let fragment = Fragment::builder(input.as_slice())
                .start_line(0)
                .file_path(case.path)
                .commit("synthetic-additional-coverage")
                .build();
            let result = engine.scan_fragment(&fragment, &ScanOptions::default());
            assert!(result.is_complete());
            assert!(
                for_rule(result.findings(), case.rule).is_empty(),
                "{}",
                case.rule
            );
        }
    }
    for case in PRIMARY {
        let path = format!("node_modules/{}", case.path);
        assert!(
            scan(selected(), &case.bytes(), &path).is_empty(),
            "{}",
            case.rule
        );
    }
}

#[test]
fn every_primary_rule_preserves_case_insensitive_secret_stopwords() {
    let words = PRIMARY
        .iter()
        .map(|case| {
            let secret = String::from_utf8(secret(case).0).unwrap();
            let middle = secret.len() / 2;
            toml::Value::String(secret[middle..middle + 4].to_ascii_uppercase())
        })
        .collect();
    let mut allowlist = toml::Table::new();
    allowlist.insert("stopwords".into(), toml::Value::Array(words));
    let engine = engine_with_allowlist(&toml::Value::Table(allowlist));
    for case in PRIMARY {
        assert!(scan_case(&engine, case).is_empty(), "{}", case.rule);
    }
}

#[test]
fn every_primary_rule_remains_subject_to_explicit_resource_limits() {
    for case in PRIMARY {
        let input = case.bytes();
        let fragment = fragment(&input, case.path);
        assert_budgets_stop(
            selected(),
            &fragment,
            &ScanOptions::default(),
            &smallest_budgets(),
            case.rule,
        );
        assert!(
            within_target_size(selected(), &fragment, input.len() - 1).is_empty(),
            "{}",
            case.rule
        );
    }
}

fn long_input(rule: &str, length: usize) -> (String, &'static str, [usize; 2]) {
    let alphabet = "A0b1C2d3E4f5G6h7J8k9L0m1N2p3Q4r5S6t7U8v9W0x1Y2z3";
    let case = PRIMARY
        .iter()
        .find(|case| case.rule == rule)
        .unwrap_or_else(|| panic!("no primary case {rule}"));
    let input = String::from_utf8(case.bytes()).unwrap();
    let (original, [start, _]) = secret(case);
    let original = String::from_utf8(original).unwrap();
    let secret = match rule {
        "rustleaks.datastax-astra-application-token" => {
            format!("AstraCS:{}", repeated(alphabet, length))
        }
        "rustleaks.fullstory-api-key" => format!("na1.{}", repeated(alphabet, length)),
        "rustleaks.canadian-digital-service-notify-api-key" => {
            original.replacen("svc7", &repeated(alphabet, length), 1)
        }
        "rustleaks.workato-developer-api-token" | "rustleaks.temporal-cloud-api-key" => {
            let (prefix, _) = original.rsplit_once('.').unwrap();
            format!("{prefix}.{}", repeated(alphabet, length))
        }
        _ => unreachable!(),
    };
    (
        input.replacen(&original, &secret, 1),
        case.path,
        [start, start + secret.len()],
    )
}

#[test]
fn unbounded_source_bodies_preserve_large_payloads_and_explicit_limits() {
    for rule in [
        "rustleaks.datastax-astra-application-token",
        "rustleaks.fullstory-api-key",
        "rustleaks.workato-developer-api-token",
        "rustleaks.temporal-cloud-api-key",
        "rustleaks.canadian-digital-service-notify-api-key",
    ] {
        let engine = super::native_harness::selected([rule]);
        for length in [8_192, 262_144] {
            assert_long_input(&engine, long_input(rule, length), rule, length);
        }
    }
}

fn assert_long_input(
    engine: &Engine,
    (input, path, expected): (String, &str, [usize; 2]),
    rule: &str,
    length: usize,
) {
    let findings = scan(engine, input.as_bytes(), path);
    assert_eq!(findings.len(), 1, "{rule} {length}");
    assert_eq!(
        findings[0].secret_range(),
        range(expected[0], expected[1]),
        "{rule} {length}"
    );
    assert_eq!(
        findings[0].secret().as_bytes(),
        &input.as_bytes()[expected[0]..expected[1]],
        "{rule} {length}"
    );
    let fragment = fragment(input.as_bytes(), path);
    assert_budgets_stop(
        engine,
        &fragment,
        &ScanOptions::default(),
        &[
            ScanBudget::unlimited().max_finding_payload_bytes(1_024),
            ScanBudget::unlimited().max_work_units(0),
        ],
        &format!("{rule} {length}"),
    );
    let skipped = engine.scan_fragment(
        &fragment,
        &ScanOptions::builder().max_target_bytes(Some(1_024)).build(),
    );
    assert!(skipped.findings().is_empty(), "{rule} {length}");
}

#[test]
fn notify_unbounded_whitespace_and_service_name_remain_resource_controlled() {
    let rule = "rustleaks.canadian-digital-service-notify-api-key";
    let engine = Engine::builder(shipped_config().select_rules([rule]).unwrap())
        .build()
        .unwrap();
    for length in [8_192, 262_144] {
        let (input, path, expected) = long_input(rule, length);
        let whitespace = repeated("\t\n\u{b}\u{c}\r ", length);
        let input = input.replacen("ApiKey-v1 ", &format!("ApiKey-v1{whitespace}"), 1);
        // A varied service name grows alongside whitespace so the complete
        // source-shaped credential remains above its entropy threshold.
        assert_long_input(
            &engine,
            (input, path, [expected[0], expected[1] + length - 1]),
            rule,
            length,
        );
    }
}
