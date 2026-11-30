//! Cases for the Mapbox, Vercel and Bitwarden rules, with the cases in
//! `support/coverage_cases/remaining_verified_rules.rs`.
#![forbid(unsafe_code)]
#![allow(missing_docs)]

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;

use rustleaks_core::model::{Finding, Fragment, ScanOptions};
use rustleaks_core::{Engine, ScanBudget, ScanControl, ScanTermination};

use super::one_rule_engine as custom;

use super::coverage_cases::remaining_verified_rules::{
    CASES, PREDICATES, PRIMARY, SELECTED_RULES, SOURCE_PATHS, SOURCE_SECRET_REGEXES,
    SOURCE_SECRET_SAMPLES, SOURCE_STOPWORDS,
};
use super::coverage_cases::{Case, assert_found, text};
use super::native_harness::{
    assert_budgets_stop, fragment, rule_tables, scan_case as scan, shipped,
    shipped_config as config, smallest_budgets, without_rules,
};

use super::rule_scan::{byte_entropy, ordinary_engine};

fn engines() -> &'static BTreeMap<&'static str, Engine> {
    static ENGINES: OnceLock<BTreeMap<&'static str, Engine>> = OnceLock::new();
    ENGINES.get_or_init(|| {
        SELECTED_RULES
            .iter()
            .map(|id| (*id, super::native_harness::selected([*id])))
            .collect()
    })
}
fn assert_case(case: &Case, findings: &[Finding]) {
    assert_found(case, &[case.rule], findings);
}
fn rule(id: &str) -> toml::Value {
    rule_tables(&[id]).remove(0)
}

#[test]
fn every_source_case_preserves_exact_report_secret_and_original_byte_geometry() {
    assert_eq!(SELECTED_RULES.len(), 3);
    for case in PRIMARY.iter().chain(CASES) {
        assert_case(case, &scan(&engines()[case.rule], case));
        if let Some(control) = &case.control {
            let mut modified = rule(case.rule);
            assert!(
                modified
                    .as_table_mut()
                    .unwrap()
                    .remove(control.field)
                    .is_some()
            );
            assert_eq!(
                scan(&custom(modified), case).len(),
                control.count,
                "{} isolated {}",
                case.name,
                control.field
            );
        }
    }
}

#[test]
fn each_primary_case_is_reported_only_by_its_own_rule() {
    let others = without_rules(SELECTED_RULES.iter().copied());
    for case in PRIMARY {
        assert!(scan(&others, case).is_empty(), "{}", case.name);
        let findings = scan(shipped(), case);
        assert_case(case, &findings);
        assert_eq!(findings.len(), 1, "{}", case.name);
    }
}

#[test]
fn keywords_and_projection_keep_actual_predicates() {
    for (id, predicate, algorithm, reject, threshold) in PREDICATES {
        let selected = config().select_rules([*id]).unwrap();
        let rule = selected.rule(id).unwrap();
        assert_eq!(rule.native_predicate_algorithm(), *predicate);
        assert_eq!(
            rule.native_entropy(),
            Some((*algorithm, *reject, *threshold))
        );
    }
    for case in PRIMARY {
        let mut changed = rule(case.rule);
        changed["keywords"] = toml::Value::Array(vec![toml::Value::String(
            "missing-synthetic-keyword".into(),
        )]);
        assert!(scan(&custom(changed.clone()), case).is_empty());
        changed["keywords"] = toml::Value::Array(vec![]);
        assert_case(case, &scan(&custom(changed), case));
        let mut changed = rule(case.rule);
        let allow = toml::from_str::<toml::Value>(
            "description='synthetic rule control'\nregexTarget='secret'\nregexes=['.*']",
        )
        .unwrap();
        changed
            .as_table_mut()
            .unwrap()
            .entry("allowlists")
            .or_insert_with(|| toml::Value::Array(vec![]))
            .as_array_mut()
            .unwrap()
            .push(allow);
        assert!(scan(&custom(changed), case).is_empty());
    }
}

fn local_count(rule: toml::Value, value: &str, path: &str) -> usize {
    let engine = ordinary_engine(rule);
    let input = format!("probe:{value}END");
    let fragment = Fragment::builder(input.as_bytes())
        .start_line(0)
        .file_path(path)
        .build();
    let result = engine.scan_fragment(&fragment, &ScanOptions::default());
    assert!(result.is_complete());
    result.findings().len()
}
fn source_probe(mut rule: toml::Value) -> toml::Value {
    let t = rule.as_table_mut().unwrap();
    t.remove("entropy");
    t.remove("predicate");
    t.insert(
        "regex".into(),
        toml::Value::String("(?s)probe:(.*)END".into()),
    );
    t.insert("secretGroup".into(), toml::Value::Integer(1));
    t.insert("keywords".into(), toml::Value::Array(vec![]));
    rule
}

#[test]
fn source_filters_are_unmasked_and_bound_to_the_exact_fields() {
    for id in [
        "rustleaks.mapbox-secret-token",
        "rustleaks.vercel-ai-gateway-key",
    ] {
        let source = source_probe(rule(id));
        assert_eq!(
            source["allowlists"][0]["regexes"].as_array().unwrap().len(),
            13
        );
        assert_eq!(
            source["allowlists"][1]["paths"].as_array().unwrap().len(),
            23
        );
        for (index, (sample, regex_index)) in SOURCE_SECRET_SAMPLES.iter().enumerate() {
            let value = String::from_utf8(text(sample)).unwrap();
            assert_eq!(
                local_count(source.clone(), &value, "src/settings.txt"),
                0,
                "{id} sample {index}"
            );
            let mut changed = source.clone();
            let regexes = changed["allowlists"][0]["regexes"].as_array_mut().unwrap();
            assert_eq!(
                regexes[*regex_index].as_str(),
                Some(SOURCE_SECRET_REGEXES[*regex_index])
            );
            regexes.remove(*regex_index);
            assert_eq!(
                local_count(changed, &value, "src/settings.txt"),
                1,
                "{id} sample {index}"
            );
        }
        for value in SOURCE_STOPWORDS {
            let value = String::from_utf8(text(value)).unwrap();
            assert_eq!(local_count(source.clone(), &value, "src/settings.txt"), 0);
            let mut changed = source.clone();
            changed["allowlists"][0]
                .as_table_mut()
                .unwrap()
                .remove("stopwords");
            assert_eq!(local_count(changed, &value, "src/settings.txt"), 1);
        }
        assert_eq!(
            local_count(source, "DatabaseXrefactorlog", "src/settings.txt"),
            1
        );
    }
}

#[test]
fn actual_rules_keep_every_source_path_filter() {
    assert_eq!(SOURCE_PATHS.len(), 23);
    for case in PRIMARY
        .iter()
        .filter(|c| c.rule != "rustleaks.bitwarden-cli-client-secret")
    {
        let probe = source_probe(rule(case.rule));
        for path in SOURCE_PATHS {
            assert_eq!(local_count(probe.clone(), "Q7z9b2N4c6", path), 0);
            let mut changed = probe.clone();
            changed["allowlists"].as_array_mut().unwrap().remove(1);
            assert_eq!(local_count(changed, "Q7z9b2N4c6", path), 1);
            let raw = case.bytes();
            let out =
                engines()[case.rule].scan_fragment(&fragment(&raw, path), &ScanOptions::default());
            assert!(out.is_complete());
            assert!(out.findings().is_empty());
        }
    }
}

#[test]
fn real_secret_entropy_comparators_keep_equality_behavior() {
    for case in PRIMARY {
        let entropy = byte_entropy(&case.expected()[0].secret.clone().unwrap());
        let inclusive = case.rule == "rustleaks.bitwarden-cli-client-secret";
        for (threshold, count) in [
            (entropy.next_down(), 1),
            (entropy, usize::from(!inclusive)),
            (entropy.next_up(), 0),
        ] {
            let mut changed = rule(case.rule);
            changed["entropy"]["threshold"] = toml::Value::Float(threshold);
            assert_eq!(
                scan(&custom(changed), case).len(),
                count,
                "{} {threshold}",
                case.name
            );
        }
    }
}

#[test]
fn actual_rules_keep_controlled_resource_contracts() {
    for case in PRIMARY.iter().chain(CASES.iter().filter(|c| c.budget)) {
        let input = case.bytes();
        let fragment = fragment(&input, case.path);
        let engine = &engines()[case.rule];
        let options = ScanOptions::builder().max_decode_depth(case.depth).build();
        let complete =
            engine.scan_fragment_controlled(&fragment, &options, &ScanControl::unlimited());
        assert!(complete.is_complete());
        assert_case(case, complete.findings());
        let exact = ScanBudget::unlimited().max_work_units(complete.usage().work_units());
        let repeated = engine.scan_fragment_controlled(
            &fragment,
            &options,
            &ScanControl::unlimited().with_budget(exact),
        );
        assert!(repeated.is_complete());
        assert_case(case, repeated.findings());
        assert_budgets_stop(engine, &fragment, &options, &smallest_budgets(), case.name);
        let cancel = AtomicBool::new(true);
        let outcome = engine.scan_fragment_controlled(
            &fragment,
            &options,
            &ScanControl::cancellable(&cancel),
        );
        assert_eq!(outcome.termination(), Some(&ScanTermination::Cancelled));
        assert!(outcome.findings().is_empty());
    }
}
