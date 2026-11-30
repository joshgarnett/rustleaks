//! Cases for the connection, YAML and credential-context rules, with the
//! cases in `support/coverage_cases/special_coverage.rs`.
#![forbid(unsafe_code)]
#![allow(missing_docs)]

use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustleaks_core::config::{CONNECTION_RULES_V1, ConfigError, ConfigLoader};
use rustleaks_core::model::{ByteRange, ByteText, Finding, FindingRange, Fragment, ScanOptions};
use rustleaks_core::{Engine, ScanBudget, ScanControl};

use super::compile_rule_files;
use super::coverage_cases::special_coverage::{CASES, ENTROPY, PRIMARY, SELECTED_RULES, TUPLES};
use super::coverage_cases::{Case, assert_expected, assert_found, reports};
use super::native_harness::{
    allowlisted_engine, assert_budgets_stop, assert_global_allowlists, coordinates, for_rule,
    fragment, rule_tables, scan, scan_case, shipped, shipped_config, smallest_budgets,
    within_target_size, without_rules,
};

use super::rule_scan::ordinary_engine as ordinary_single_rule;

fn selected() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| super::native_harness::selected(SELECTED_RULES.iter().copied()))
}

/// The shipped rules without this file's selected rules.
fn without_selected_rules() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| without_rules(SELECTED_RULES.iter().copied()))
}

fn range(start: usize, end: usize) -> FindingRange {
    FindingRange::Exact(ByteRange::new(start, end).unwrap())
}

/// The secret of the first expected finding of `case`.
fn first_secret(case: &Case) -> Vec<u8> {
    case.expected()[0].secret.clone().unwrap()
}

#[test]
fn every_concrete_family_case_and_endpoint_has_exact_expectations() {
    assert_eq!(PRIMARY.len(), 18);
    for case in PRIMARY.iter().chain(CASES) {
        assert_eq!(case.count, case.found.len(), "{}", case.name);
        let findings = scan_case(selected(), case);
        assert_found(case, &[case.rule], &findings);
        assert!(
            findings
                .iter()
                .all(|finding| !finding.rule_id().as_bytes().ends_with(b"-tuple"))
        );
    }
}

#[test]
fn native_tuple_identity_retains_each_parent_and_only_its_own_helper() {
    assert_eq!(TUPLES.len(), 22);
    for case in TUPLES {
        let helper = format!("{}-tuple", case.rule);
        for engine in [selected(), shipped()] {
            let findings = scan_case(engine, case);
            assert_found(case, &[case.rule], &findings);
            assert!(for_rule(&findings, &helper).is_empty());
        }
    }
}

#[test]
fn helper_selection_and_native_entropy_cannot_be_bypassed() {
    assert_eq!(ENTROPY.len(), 5);
    for (rule, algorithm, reject, threshold) in ENTROPY {
        assert_eq!(
            shipped_config().rule(rule).unwrap().native_entropy(),
            Some((*algorithm, *reject, *threshold))
        );
    }
    for rule in [
        "rustleaks.azure-servicebus-key-comma",
        "rustleaks.mongodb-password-comma",
    ] {
        let helper = format!("{rule}-tuple");
        let case = PRIMARY
            .iter()
            .find(|case| case.rule == rule)
            .unwrap_or_else(|| panic!("no primary case {rule}"));
        // A selected parent keeps its helper as a rule that does not report.
        let parent_only = super::native_harness::selected([rule]);
        let parent_findings = scan_case(&parent_only, case);
        assert_found(case, &[rule], &parent_findings);
        assert!(for_rule(&parent_findings, &helper).is_empty());
        assert_eq!(parent_only.config().ordered_rule_ids(), [rule]);
        let helper_only = super::native_harness::selected([helper.as_str()]);
        assert!(scan_case(&helper_only, case).is_empty());
        let pair = super::native_harness::selected([rule, helper.as_str()]);
        assert_found(case, &[rule], &scan_case(&pair, case));
    }
    assert!(matches!(
        ConfigLoader::new().load_toml(CONNECTION_RULES_V1),
        Err(ConfigError::Decode { .. })
    ));
}

#[test]
fn shipped_rules_keep_what_other_rules_find_and_report_each_case() {
    for case in PRIMARY
        .iter()
        .chain(CASES.iter().filter(|case| !case.before.is_empty()))
    {
        let prior = scan_case(without_selected_rules(), case);
        let after = scan_case(shipped(), case);
        assert_found(case, &[case.rule], &after);
        for (present, record) in case.before {
            if record.rule == "*" {
                // The first expected finding, reported by another rule or not.
                assert_eq!(reports(case, record, &prior), *present, "{}", case.name);
                let expected = record.expected(case.rule, &case.bytes());
                let reported = after
                    .iter()
                    .filter(|finding| expected.matches(*finding))
                    .count();
                assert_eq!(reported, 1, "{}", case.name);
            } else {
                assert!(*present, "{}", case.name);
                for findings in [&prior, &after] {
                    assert!(reports(case, record, findings), "{}", case.name);
                }
            }
        }
        for finding in &prior {
            if finding.rule_id().as_bytes() == b"generic-api-key" {
                continue;
            }
            assert!(
                after.iter().any(|next| next.rule_id() == finding.rule_id()
                    && next.secret() == finding.secret()
                    && next.secret_range() == finding.secret_range()
                    && next.match_range() == finding.match_range()),
                "{}",
                case.name
            );
        }
    }
}

fn local_allowlist(allowlist: &toml::Value) -> Engine {
    allowlisted_engine(&rule_tables(SELECTED_RULES), allowlist, SELECTED_RULES)
}

#[test]
fn local_allowlists_preserve_targets_stopwords_commit_neighbors_and_markers() {
    for target in ["secret", "match", "line"] {
        let engine = local_allowlist(
            &toml::from_str(&format!("regexTarget='{target}'\nregexes=['.']")).unwrap(),
        );
        for case in PRIMARY {
            assert!(scan_case(&engine, case).is_empty());
        }
    }
    for case in PRIMARY {
        let secret = String::from_utf8(first_secret(case)).unwrap();
        let middle = secret.len() / 2;
        let mut predicate = toml::Table::new();
        predicate.insert(
            "stopwords".into(),
            toml::Value::Array(vec![toml::Value::String(
                secret[middle..middle + 4].to_ascii_uppercase(),
            )]),
        );
        let engine = local_allowlist(&toml::Value::Table(predicate));
        let input = case.bytes();
        assert!(for_rule(&scan_case(&engine, case), case.rule).is_empty());
        let engine =
            local_allowlist(&toml::from_str("commits=['synthetic-special-commit']").unwrap());
        for (commit, count) in [
            ("synthetic-special-commit", 0),
            ("synthetic-special-neighbor", 1),
        ] {
            let fragment = Fragment::builder(input.as_slice())
                .start_line(0)
                .file_path(case.path)
                .commit(commit)
                .build();
            let result = engine.scan_fragment(&fragment, &ScanOptions::default());
            assert!(result.is_complete());
            assert_eq!(
                for_rule(result.findings(), case.rule).len(),
                count,
                "{}",
                case.name
            );
        }
        // Markers are line-scoped; YAML's multi-line match is exercised by
        // explicit local predicates above rather than a trailing-line marker.
        if !input.contains(&b'\n') {
            let mut marked = input.clone();
            marked.extend_from_slice(b" # rustleaks:allow");
            let mut marker_expected = case.expected();
            if case.rule == "rustleaks.service-uri-password" {
                // The source URI path greedily includes the final semicolon.
                // Appending the marker replaces the EOF terminal with one
                // consumed space; the password capture remains unchanged.
                for expected in &mut marker_expected {
                    let Some(FindingRange::Exact(span)) = expected.match_range else {
                        panic!("{} has no match range", case.name);
                    };
                    assert_eq!(span.end(), input.len());
                    let matched = expected.matched.as_mut().unwrap();
                    assert!(matched.ends_with(b";"));
                    matched.push(b' ');
                    expected.match_range = Some(range(span.start(), span.end() + 1));
                    expected.location.as_mut().unwrap()[3] += 1;
                }
            }
            assert!(for_rule(&scan(selected(), &marked, case.path), case.rule).is_empty());
            let result = selected().scan_fragment(
                &fragment(&marked, case.path),
                &ScanOptions::builder().honor_allow_markers(false).build(),
            );
            assert!(result.is_complete());
            assert_expected(
                case.name,
                &[case.rule],
                case.count,
                &marker_expected,
                result.findings(),
            );
        }
    }
}

#[test]
fn global_target_and_commit_controls_keep_their_unrelated_positive_cases() {
    // Rule files cannot add global predicates. This ordinary-config control
    // retains each reporting expression and local filters while removing
    // native entropy/association metadata. It isolates global semantics; the
    // native tuple and entropy contracts are checked separately above.
    for case in PRIMARY {
        let mut rule = rule_tables(&[case.rule]).remove(0);
        rule.as_table_mut().unwrap().remove("entropy");
        rule.as_table_mut().unwrap().remove("required");
        assert_global_allowlists(&rule, case, &first_secret(case), "special");
    }
}

#[test]
fn every_special_family_obeys_work_record_payload_and_target_limits() {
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
        let expected = &case.expected()[0];
        let Some(FindingRange::Exact(span)) = expected.secret_range else {
            panic!("{} has no secret range", case.name);
        };
        for repetitions in [100, 10_000] {
            let mut repeated = Vec::new();
            for _ in 0..repetitions {
                repeated.extend_from_slice(&input);
                repeated.push(b'\n');
            }
            let fragment = super::native_harness::fragment(&repeated, case.path);
            let result = selected().scan_fragment_controlled(
                &fragment,
                &ScanOptions::default(),
                &ScanControl::unlimited().with_budget(ScanBudget::unlimited().max_work_units(1)),
            );
            assert!(!result.is_complete(), "{}", case.name);
            if repetitions == 100 {
                let result = selected().scan_fragment(&fragment, &ScanOptions::default());
                assert!(result.is_complete());
                let findings = for_rule(result.findings(), case.rule);
                assert_eq!(findings.len(), repetitions, "{}", case.name);
                for index in 0..repetitions {
                    let offset = index * (input.len() + 1);
                    assert!(
                        findings
                            .iter()
                            .any(|finding| Some(finding.secret().as_bytes())
                                == expected.secret.as_deref()
                                && finding.secret_range()
                                    == range(offset + span.start(), offset + span.end())),
                        "{}",
                        case.name
                    );
                }
            }
        }
    }
}

#[test]
fn long_valid_json_payloads_and_uri_tails_keep_exact_secrets_and_budget_failures() {
    for length in [8_192, 262_144] {
        let token = ["9Z7q2M8v4R1x6B5", "n3T0DkWcYpSgJfUa"]
            .concat()
            .chars()
            .cycle()
            .take(length)
            .collect::<String>();
        let payload = serde_json::json!({"iss":"https://identity.internal","sub":"service-27","aud":"deployment-api","jti":token});
        let secret = format!(
            "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.{}.",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        let jwt = format!("Authorization: Bearer {secret}\\\"");
        let uri_secret = ["A7q2M9z4", "B6w8C3v5"].concat();
        let uri = format!(
            "redis://alice:{uri_secret}@cache.internal/{};",
            "path7".repeat(length / 5)
        );
        for (rule, input, expected_secret, start) in [
            (
                "rustleaks.jwt-unsigned-bearer-escaped",
                jwt.as_str(),
                secret.as_str(),
                22,
            ),
            (
                "rustleaks.service-uri-password",
                uri.as_str(),
                uri_secret.as_str(),
                14,
            ),
        ] {
            let findings = scan(selected(), input.as_bytes(), "runtime/service.conf");
            let findings = for_rule(&findings, rule);
            assert_eq!(findings.len(), 1, "{rule} {length}");
            assert_eq!(findings[0].secret().as_bytes(), expected_secret.as_bytes());
            assert_eq!(
                findings[0].secret_range(),
                range(start, start + expected_secret.len())
            );
            assert_eq!(findings[0].match_range(), range(0, input.len()));
            assert_budgets_stop(
                selected(),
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
fn mongodb_whole_tuple_entropy_rejection_is_not_masked_by_source_filters() {
    let rule = "rustleaks.mongodb-password-comma";
    let helper = "rustleaks.mongodb-password-comma-tuple";
    let negative = CASES
        .iter()
        .find(|case| case.rule == rule && case.name.contains("entropy_reject"))
        .expect("entropy_reject case of rustleaks.mongodb-password-comma");
    let positive = CASES
        .iter()
        .find(|case| case.name == "mongodb-tuple-entropy-positive-neighbor")
        .expect("case mongodb-tuple-entropy-positive-neighbor");
    let input = negative.bytes();
    assert!(for_rule(&scan(selected(), &input, negative.path), rule).is_empty());
    assert_found(positive, &[rule], &scan_case(selected(), positive));

    // Remove exactly the helper entropy predicate. All parent/helper regexes,
    // source filters, association and inherited policy remain active.
    let mut rules = rule_tables(SELECTED_RULES);
    let tuple = rules
        .iter_mut()
        .find(|value| value["id"].as_str() == Some(helper))
        .unwrap();
    assert!(tuple.as_table_mut().unwrap().remove("entropy").is_some());
    let mut source = toml::Table::new();
    source.insert("rules".into(), toml::Value::Array(rules));
    let config = compile_rule_files(&[&toml::to_string(&source).unwrap()]);
    assert_eq!(config.rule(helper).unwrap().native_entropy(), None);
    let engine = Engine::builder(config.select_rules([rule, helper]).unwrap())
        .build()
        .unwrap();
    let findings = scan(&engine, &input, negative.path);
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.rule_id().as_bytes(), rule.as_bytes());
    assert_eq!(finding.secret().as_bytes(), b"A7q2M9z4B6w8C3v5");
    assert_eq!(finding.secret_range(), range(16, 32));
    assert_eq!(finding.match_text().as_bytes(), input.as_slice());
    assert_eq!(finding.match_range(), range(0, input.len()));
    assert_eq!(coordinates(finding.location()), [0, 0, 1, input.len()]);
    assert_eq!(finding.required_findings().len(), 1);
    let nested = &finding.required_findings()[0];
    assert_eq!(nested.rule_id().as_bytes(), helper.as_bytes());
    assert_eq!(nested.secret().as_bytes(), &input[..input.len() - 2]);
    assert_eq!(nested.secret_range(), range(0, input.len() - 2));
    assert_eq!(nested.match_text().as_bytes(), input.as_slice());
    assert_eq!(nested.match_range(), range(0, input.len()));
    assert_eq!(coordinates(nested.location()), [0, 0, 1, input.len()]);
}

#[test]
fn yaml_source_and_inherited_paths_are_independent_of_its_required_suffix() {
    let id = "rustleaks.kubernetes-secret-yaml-long-context";
    let original = rule_tables(&[id]).remove(0);
    let local = ordinary_single_rule(original.clone());
    let mut without_local_paths = original;
    let predicates = without_local_paths["allowlists"].as_array_mut().unwrap();
    let before = predicates.len();
    predicates.retain(|predicate| !predicate.as_table().unwrap().contains_key("paths"));
    assert_eq!(predicates.len() + 1, before);
    // Preserve the positive .yaml/.yml requirement and every non-path filter.
    assert_eq!(without_local_paths["path"].as_str(), Some(r"(?i)\.ya?ml$"));
    let lexical = ordinary_single_rule(without_local_paths.clone());
    let mut source = toml::Table::new();
    source.insert(
        "rules".into(),
        toml::Value::Array(vec![without_local_paths]),
    );
    let config = compile_rule_files(&[&toml::to_string(&source).unwrap()]);
    let inherited = Engine::builder(config.select_rules([id]).unwrap())
        .build()
        .unwrap();
    let case = CASES
        .iter()
        .find(|case| case.name == "kubernetes-path-positive-neighbor")
        .expect("case kubernetes-path-positive-neighbor");
    let input = case.bytes();
    for path in [
        "vendor/github.com/fixture/secret.yaml",
        "node_modules/runtime/service.yaml",
    ] {
        assert!(
            scan(&local, &input, path).is_empty(),
            "local source filter: {path}"
        );
        assert_expected(
            path,
            &[id],
            case.count,
            &case.expected(),
            &scan(&lexical, &input, path),
        );
        assert!(
            scan(&inherited, &input, path).is_empty(),
            "inherited global filter: {path}"
        );
    }
    for engine in [&local, &lexical, &inherited] {
        assert_expected(
            "path neighbor",
            &[id],
            case.count,
            &case.expected(),
            &scan(engine, &input, "runtime/service.yaml"),
        );
    }
}

#[test]
fn kubernetes_long_context_location_is_the_whole_match_and_decoding_adds_a_finding() {
    // The provider rule file documents the secret as the data item, while report
    // lines and columns describe the whole match (docs/user/reports.md). The
    // match starts at `kind`, so it starts on line 0 at column 1, not on the
    // line of the data item. A fragment without a start line counts from 0.
    let id = "rustleaks.kubernetes-secret-yaml-long-context";
    let engine = super::native_harness::selected([id]);
    let value = b"U3ludGhldGljVmFsdWUyMDI2"; // Base64 of "SyntheticValue2026".
    let mut body = b"kind: Secret\n#".to_vec();
    body.extend([b'x'; 230]);
    body.extend(b"\ndata:\n  opaque: ");
    body.extend(value);
    // LF bytes are at 12, 244 and 250; the data item is at 253..285.
    assert_eq!(body.len(), 285);
    let secret = b"opaque: U3ludGhldGljVmFsdWUyMDI2";

    // With a final LF, the match ends on line 3. Its last byte is at position
    // 34 of that line, and a later line adds 1 to the column.
    let mut terminated = body.clone();
    terminated.push(b'\n');
    // Without a final LF, the match ends after the last line break. The
    // location helper then keeps the start line as the end line and leaves
    // the end column at 0.
    for (name, input, end) in [
        ("final LF", &terminated, [3, 35]),
        ("no final LF", &body, [0, 0]),
    ] {
        let findings = scan(&engine, input, "deploy/secret.yaml");
        assert_eq!(findings.len(), 1, "{name}");
        let finding = &findings[0];
        assert_eq!(finding.secret().as_bytes(), secret, "{name}");
        assert_eq!(finding.match_text().as_bytes(), &body[..], "{name}");
        assert_eq!(finding.secret_range(), range(253, 285), "{name}");
        assert_eq!(finding.match_range(), range(0, 285), "{name}");
        assert_eq!(
            coordinates(finding.location()),
            [0, end[0], 1, end[1]],
            "{name}"
        );
        assert!(finding.tags().is_empty(), "{name}");
    }

    // Decoding also scans the decoded value, as for the default rules. The
    // decoded finding is reported next to the raw one, and its columns cover
    // the encoded text in the input.
    let options = ScanOptions::builder().max_decode_depth(1).build();
    let outcome = engine.scan_fragment(&fragment(&terminated, "deploy/secret.yaml"), &options);
    assert!(outcome.is_complete());
    let (raw, decoded): (Vec<&Finding>, Vec<&Finding>) = outcome
        .findings()
        .iter()
        .partition(|finding| finding.tags().is_empty());
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].secret().as_bytes(), secret);
    assert_eq!(decoded.len(), 1);
    assert_eq!(
        decoded[0].secret().as_bytes(),
        b"opaque: SyntheticValue2026"
    );
    let tags = decoded[0]
        .tags()
        .iter()
        .map(ByteText::as_bytes)
        .collect::<Vec<_>>();
    assert_eq!(tags, [&b"decoded:base64"[..], b"decode-depth:1"]);
    assert_eq!(coordinates(decoded[0].location()), [0, 3, 1, 35]);
}
