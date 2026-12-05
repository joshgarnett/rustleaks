//! Cases for the association rules (a secret with a nearby helper value) and
//! the Packagist rules, with the cases in
//! `support/coverage_cases/association_coverage.rs`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use rustleaks_core::config::{ConfigLoader, ConfigOrigin};
use rustleaks_core::model::{Finding, FindingRange, Fragment, ScanOptions};
use rustleaks_core::{Engine, ScanBudget, ScanControl};

use super::compile_rule_files;
use super::coverage_cases::association_coverage::{
    BUFFERS, CASES, ENTROPY, GRAPHS, HELPER_ENTROPY, PACKAGIST, PRIMARY, SELECTED_RULES,
    SOURCE_BYTES, SOURCE_FILTER_SAMPLES, SOURCE_PATHS, UNICODE_INVALID,
};
use super::coverage_cases::{Case, assert_found, text};
use super::native_harness::{
    assert_budgets_stop, for_rule, fragment, rule_tables, scan_case as scan, shipped,
    shipped_config as config, smallest_budgets, within_target_size, without_rules,
};

use super::rule_scan::byte_entropy;

const PACKAGIST_RULES: [&str; 2] = [
    "rustleaks.packagist-api-secret",
    "rustleaks.packagist-api-key",
];

/// An association graph: its ID, the parent rule and the helper rules.
type Graph = (&'static str, &'static str, &'static [&'static str]);

fn graph_engines() -> &'static BTreeMap<&'static str, Engine> {
    static ENGINES: OnceLock<BTreeMap<&'static str, Engine>> = OnceLock::new();
    ENGINES.get_or_init(|| {
        GRAPHS
            .iter()
            .map(|graph| (graph.0, super::native_harness::selected(graph_ids(graph))))
            .collect()
    })
}
/// The shipped rules without this file's selected rules.
fn without_selected_rules() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| without_rules(SELECTED_RULES.iter().copied()))
}
fn packagist() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| super::native_harness::selected(PACKAGIST_RULES))
}
fn assert_case(case: &Case, findings: &[Finding]) {
    assert_found(case, &case.rules(&PACKAGIST_RULES), findings);
    assert!(
        findings.iter().all(|f| !f
            .rule_id()
            .as_bytes()
            .starts_with(b"rustleaks.association.helper.")),
        "{}",
        case.name
    );
}

#[test]
fn every_concrete_family_case_checks_independent_geometry() {
    assert_eq!(PRIMARY.len(), 26);
    for case in PRIMARY.iter().chain(CASES).chain(UNICODE_INVALID) {
        assert_case(case, &scan(&graph_engines()[case.graph], case));
        if let Some(control) = &case.control {
            let mut rules = selected_rules();
            let rule = rules
                .iter_mut()
                .find(|r| r["id"].as_str() == Some(control.rule))
                .unwrap();
            if control.regex.is_empty() {
                rule.as_table_mut().unwrap().remove(control.field);
            } else {
                let mut removed = 0;
                for allowlist in rule["allowlists"].as_array_mut().unwrap() {
                    if let Some(regexes) = allowlist
                        .get_mut("regexes")
                        .and_then(toml::Value::as_array_mut)
                    {
                        let before = regexes.len();
                        regexes.retain(|value| value.as_str() != Some(control.regex));
                        removed += before - regexes.len();
                    }
                }
                assert_eq!(removed, 1);
            }
            let graph = GRAPHS
                .iter()
                .find(|graph| graph.0 == case.graph)
                .unwrap_or_else(|| panic!("no graph for case {}", case.name));
            assert_eq!(
                scan(&custom(rules, graph_ids(graph)), case).len(),
                control.count,
                "{} isolated {}",
                case.name,
                control.field
            );
        }
    }
    for (rule, algorithm, reject, threshold) in ENTROPY {
        assert_eq!(
            config().rule(rule).unwrap().native_entropy(),
            Some((*algorithm, *reject, *threshold))
        );
    }
}

#[test]
fn exact_source_byte_patterns_preserve_bridges_bounds_guards_and_capture_policy() {
    let rules = selected_rules();
    let associations: Vec<_> = rules
        .iter()
        .filter(|r| {
            r["id"]
                .as_str()
                .unwrap()
                .starts_with("rustleaks.association.")
        })
        .collect();
    assert_eq!(associations.len(), 56);
    for rule in associations {
        assert_eq!(rule["regex"]["dialect"].as_str(), Some("bytes-v1"));
        assert!(
            rule["regex"]["pattern"]
                .as_str()
                .is_some_and(|pattern| !pattern.is_empty())
        );
    }
    for case in SOURCE_BYTES {
        let selected = &graph_engines()[case.graph];
        for engine in [selected, shipped()] {
            assert_case(case, &scan(engine, case));
        }
        let input = case.bytes();
        let fragment = fragment(&input, case.path);
        let result = selected.scan_fragment_controlled(
            &fragment,
            &ScanOptions::default(),
            &ScanControl::unlimited()
                .with_budget(ScanBudget::unlimited().max_normalization_bytes(0)),
        );
        assert!(result.is_complete(), "{}", case.name);
        assert_case(case, result.findings());
    }
}

#[test]
fn full_match_windows_multiline_keywords_and_input_buffers_keep_exact_records() {
    for case in BUFFERS {
        for engine in [&graph_engines()[case.graph], shipped()] {
            assert_case(case, &scan(engine, case));
        }
    }
}

#[test]
fn packagist_roles_are_independent_bounded_occurrences_without_pair_selection() {
    for case in PACKAGIST {
        for engine in [packagist(), shipped()] {
            assert_case(case, &scan(engine, case));
        }
        if case.custom_allowlist {
            let expected = &case.expected()[0];
            let mut rules = selected_rules();
            let rule = rules
                .iter_mut()
                .find(|r| r["id"].as_str() == Some(expected.rule.as_str()))
                .unwrap();
            rule.as_table_mut().unwrap().insert(
                "allowlists".into(),
                toml::Value::Array(vec![
                    toml::from_str(&format!(
                        "regexTarget = 'secret'\nstopWords = [{}]",
                        serde_json::to_string(
                            &String::from_utf8(expected.secret.clone().unwrap()).unwrap()
                        )
                        .unwrap()
                    ))
                    .unwrap(),
                ]),
            );
            assert!(scan(&custom(rules, PACKAGIST_RULES), case).is_empty());
        }
        if case.finite_budgets {
            check_resource_limits(packagist(), case);
        }
    }
}

#[test]
fn shipped_rules_keep_what_other_rules_find() {
    for case in PRIMARY
        .iter()
        .chain(PACKAGIST.iter().filter(|c| c.name.ends_with("/standalone")))
    {
        let before = scan(without_selected_rules(), case);
        let after = scan(shipped(), case);
        assert_case(case, &after);
        for f in &before {
            // Generic findings can be suppressed by an exact specific rule.
            // Other rules keep their exact occurrence and bytes.
            if f.rule_id().as_bytes() == b"generic-api-key" {
                continue;
            }
            assert!(
                after.iter().any(|g| g.rule_id() == f.rule_id()
                    && g.secret() == f.secret()
                    && g.match_text() == f.match_text()
                    && g.secret_range() == f.secret_range()
                    && g.match_range() == f.match_range()
                    && g.location() == f.location()),
                "{}",
                case.name
            );
        }
    }
}

fn selected_rules() -> Vec<toml::Value> {
    static RULES: OnceLock<Vec<toml::Value>> = OnceLock::new();
    RULES.get_or_init(|| rule_tables(SELECTED_RULES)).clone()
}
fn custom<'a>(mut rules: Vec<toml::Value>, ids: impl IntoIterator<Item = &'a str>) -> Engine {
    let ids: Vec<_> = ids.into_iter().collect();
    // Mutation cases select one complete graph. Exclude unrelated native
    // rules before compilation, retaining original IDs, edges and fields.
    // The default rules and global allowlists are compiled before them.
    rules.retain(|rule| ids.contains(&rule["id"].as_str().unwrap()));
    let mut source = toml::Table::new();
    source.insert("rules".into(), toml::Value::Array(rules));
    let text = toml::to_string(&source).unwrap();
    let compiled = compile_rule_files(&[&text]);
    Engine::builder(compiled.select_rules(ids).unwrap())
        .build()
        .unwrap()
}
/// Builds mutation variants with fewer embedded default-policy compilations.
///
/// Each variant keeps only its own complete graph, as in [`custom`]. Variants
/// that share a compilation have disjoint rule IDs, so selecting a variant's
/// IDs yields an engine with exactly that variant's rules beside the same
/// embedded default/global policy. The projection is checked against
/// [`custom`] by `batched_mutation_compilation_matches_isolated_compilation`.
fn custom_batch(variants: Vec<(Vec<toml::Value>, Vec<&str>)>) -> Vec<Engine> {
    // The largest rule file text and rule count of one shared compilation.
    const GROUP_BYTES: usize = 512 * 1024;
    const GROUP_RULES: usize = 1_024;
    struct Group<'a> {
        ids: BTreeSet<String>,
        bytes: usize,
        rules: Vec<toml::Value>,
        members: Vec<(usize, Vec<&'a str>)>,
    }
    let count = variants.len();
    let mut groups: Vec<Group<'_>> = Vec::new();
    for (index, (mut rules, ids)) in variants.into_iter().enumerate() {
        rules.retain(|rule| ids.contains(&rule["id"].as_str().unwrap()));
        let rule_ids: BTreeSet<String> = rules
            .iter()
            .map(|rule| rule["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(rule_ids.len(), rules.len());
        let mut source = toml::Table::new();
        source.insert("rules".into(), toml::Value::Array(rules.clone()));
        let bytes = toml::to_string(&source).unwrap().len();
        let group = groups.iter_mut().find(|group| {
            group.ids.is_disjoint(&rule_ids)
                && group.bytes + bytes <= GROUP_BYTES
                && group.ids.len() + rule_ids.len() <= GROUP_RULES
        });
        let group = if let Some(group) = group {
            group
        } else {
            groups.push(Group {
                ids: BTreeSet::new(),
                bytes: 0,
                rules: Vec::new(),
                members: Vec::new(),
            });
            groups.last_mut().unwrap()
        };
        group.ids.extend(rule_ids);
        group.bytes += bytes;
        group.rules.extend(rules);
        group.members.push((index, ids));
    }
    let mut engines: Vec<Option<Engine>> = (0..count).map(|_| None).collect();
    for group in groups {
        let mut source = toml::Table::new();
        source.insert("rules".into(), toml::Value::Array(group.rules));
        let text = toml::to_string(&source).unwrap();
        let compiled = compile_rule_files(&[&text]);
        for (index, ids) in group.members {
            engines[index] = Some(
                Engine::builder(compiled.select_rules(ids).unwrap())
                    .build()
                    .unwrap(),
            );
        }
    }
    engines.into_iter().map(Option::unwrap).collect()
}
fn graph_ids(graph: &Graph) -> Vec<&'static str> {
    std::iter::once(graph.1)
        .chain(graph.2.iter().copied())
        .collect()
}
fn primary(graph: &Graph) -> &'static Case {
    PRIMARY
        .iter()
        .find(|c| c.graph == graph.0)
        .unwrap_or_else(|| panic!("no primary case for {}", graph.0))
}

#[test]
fn every_graph_keeps_its_helpers_under_selection_and_accounts_for_support_multiplicity() {
    for graph in GRAPHS {
        let (id, parent, helpers) = *graph;
        let case = primary(graph);
        let ids = graph_ids(graph);
        // A selected parent keeps the helpers that are not selected, as rules
        // that do not report.
        for omitted in helpers {
            let selected = config()
                .select_rules(ids.iter().copied().filter(|id| id != omitted))
                .unwrap();
            assert!(selected.rule(omitted).unwrap().skip_report());
            let engine = Engine::builder(selected).build().unwrap();
            assert_case(case, &scan(&engine, case));
        }
        let engine = super::native_harness::selected([parent]);
        assert_case(case, &scan(&engine, case));
        let engine = super::native_harness::selected(helpers.iter().copied());
        assert!(scan(&engine, case).is_empty(), "{}", case.name);
        assert_case(case, &scan(&graph_engines()[id], case));
        let helper_matches: Vec<Vec<u8>> = case.expected()[0]
            .required
            .clone()
            .unwrap()
            .into_iter()
            .map(|helper| helper.matched.unwrap())
            .collect();
        let mut repeated = case.bytes();
        for matched in &helper_matches {
            for _ in 0..7 {
                repeated.extend_from_slice(b" ; ");
                repeated.extend_from_slice(matched);
            }
        }
        let fragment = super::native_harness::fragment(&repeated, case.path);
        let result = graph_engines()[id].scan_fragment(&fragment, &ScanOptions::default());
        assert!(result.is_complete(), "{}", case.name);
        let findings = for_rule(result.findings(), parent);
        assert_eq!(findings.len(), 1, "{}", case.name);
        let supports = findings[0].required_findings();
        assert_eq!(supports.len(), helpers.len() * 8, "{}", case.name);
        for helper in helpers {
            let found: Vec<_> = supports
                .iter()
                .filter(|f| f.rule_id().as_bytes() == helper.as_bytes())
                .collect();
            assert_eq!(found.len(), 8, "{} {helper}", case.name);
            let mut last_start = None;
            for support in found {
                let FindingRange::Exact(secret_range) = support.secret_range() else {
                    panic!("raw support range missing");
                };
                let FindingRange::Exact(match_range) = support.match_range() else {
                    panic!("raw support match range missing");
                };
                assert_eq!(
                    &repeated[secret_range.start()..secret_range.end()],
                    support.secret().as_bytes()
                );
                assert_eq!(
                    &repeated[match_range.start()..match_range.end()],
                    support.match_text().as_bytes()
                );
                assert!(last_start.is_none_or(|previous| previous < match_range.start()));
                last_start = Some(match_range.start());
            }
        }
        // Parent plus admitted helpers fit. Copying supports into a parent
        // consumes additional record capacity and must fail atomically.
        assert_budgets_stop(
            &graph_engines()[id],
            &fragment,
            &ScanOptions::default(),
            &[ScanBudget::unlimited().max_finding_records(supports.len() + 1)],
            case.name,
        );
        let mut stress = case.bytes();
        for matched in &helper_matches {
            for _ in 0..1000 {
                stress.extend_from_slice(b" ; ");
                stress.extend_from_slice(matched);
            }
        }
        assert_budgets_stop(
            &graph_engines()[id],
            &super::native_harness::fragment(&stress, case.path),
            &ScanOptions::default(),
            &[
                ScanBudget::unlimited().max_work_units(1),
                ScanBudget::unlimited().max_collected_spans(1),
                ScanBudget::unlimited().max_finding_records(1),
                ScanBudget::unlimited().max_finding_payload_bytes(1),
            ],
            case.name,
        );
    }
}

fn check_resource_limits(engine: &Engine, case: &Case) {
    let input = case.bytes();
    let fragment = fragment(&input, case.path);
    assert_budgets_stop(
        engine,
        &fragment,
        &ScanOptions::default(),
        &smallest_budgets(),
        case.name,
    );
    for (maximum, expected) in [(input.len() - 1, 0), (input.len(), case.found.len())] {
        assert_eq!(
            within_target_size(engine, &fragment, maximum).len(),
            expected,
            "{}",
            case.name
        );
    }
}
#[test]
fn every_graph_enforces_independent_resource_limits() {
    for case in PRIMARY {
        check_resource_limits(&graph_engines()[case.graph], case);
    }
    for case in CASES.iter().filter(|c| c.name.contains("/source-length-")) {
        let engine = &graph_engines()[case.graph];
        if case.found.is_empty() {
            assert_budgets_stop(
                engine,
                &Fragment::builder(case.bytes()).start_line(0).build(),
                &ScanOptions::default(),
                &[ScanBudget::unlimited().max_work_units(0)],
                case.name,
            );
        } else {
            check_resource_limits(engine, case);
        }
    }
}

#[test]
fn real_graph_source_filters_and_keywords_gate_each_component() {
    let mut checks = Vec::new();
    let mut variants = Vec::new();
    for graph in GRAPHS {
        let case = primary(graph);
        let ids = graph_ids(graph);
        let parent = case.expected().remove(0);
        let records: Vec<_> = std::iter::once(parent.clone())
            .chain(parent.required.clone().unwrap())
            .collect();
        for record in records {
            for kind in ["keyword", "path", "secret", "match", "commit"] {
                let mut rules = selected_rules();
                let rule = rules
                    .iter_mut()
                    .find(|r| r["id"].as_str() == Some(record.rule.as_str()))
                    .unwrap();
                let table = rule.as_table_mut().unwrap();
                if kind == "keyword" {
                    table.insert(
                        "keywords".into(),
                        toml::Value::Array(vec![toml::Value::String(
                            "absent-association-keyword-97".into(),
                        )]),
                    );
                } else if kind == "path" {
                    table.insert(
                        "path".into(),
                        toml::Value::String("^absent-association-path-97$".into()),
                    );
                } else {
                    let value = if kind == "commit" {
                        "commits = ['fixture-association-commit']".to_owned()
                    } else {
                        let target = if kind == "secret" {
                            &record.secret
                        } else {
                            &record.matched
                        };
                        let token = String::from_utf8(target.clone().unwrap()).unwrap();
                        if kind == "secret" {
                            format!(
                                "regexTarget = 'secret'\nstopWords = [{}]",
                                serde_json::to_string(&token).unwrap()
                            )
                        } else {
                            format!(
                                "regexTarget = 'match'\nregexes = [{}]",
                                serde_json::to_string(&regex_literal(&token)).unwrap()
                            )
                        }
                    };
                    table
                        .entry("allowlists")
                        .or_insert(toml::Value::Array(vec![]))
                        .as_array_mut()
                        .unwrap()
                        .push(toml::from_str(&value).unwrap());
                }
                variants.push((rules, ids.clone()));
                checks.push((case, record.clone(), kind));
            }
        }
    }
    for ((case, record, kind), engine) in checks.into_iter().zip(custom_batch(variants)) {
        if kind == "commit" {
            let input = case.bytes();
            for (commit, count) in [
                ("fixture-association-commit", 0),
                ("fixture-association-neighbor", 1),
            ] {
                let fragment = Fragment::builder(input.as_slice())
                    .start_line(0)
                    .file_path(case.path)
                    .commit(commit)
                    .build();
                let result = engine.scan_fragment(&fragment, &ScanOptions::default());
                assert!(result.is_complete());
                assert_eq!(
                    result.findings().len(),
                    count,
                    "{} {}",
                    case.name,
                    record.rule
                );
            }
        } else {
            assert!(
                scan(&engine, case).is_empty(),
                "{} {} {kind}",
                case.name,
                record.rule
            );
        }
    }
}
fn regex_literal(value: &str) -> String {
    let mut out = String::from("^");
    for ch in value.chars() {
        if r"\.+*?()|[]{}^$".contains(ch) {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('$');
    out
}

#[test]
fn source_filters_are_preserved_and_exercised_without_detector_language_masking() {
    for mut rule in selected_rules().into_iter().filter(|r| {
        r["id"]
            .as_str()
            .unwrap()
            .starts_with("rustleaks.association.")
            && r["allowlists"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a.get("regexTarget").and_then(toml::Value::as_str) == Some("secret"))
    }) {
        let id = rule["id"].as_str().unwrap().to_owned();
        let table = rule.as_table_mut().unwrap();
        table.remove("required");
        table.remove("entropy");
        table.insert("skipReport".into(), toml::Value::Boolean(false));
        table.insert(
            "regex".into(),
            toml::Value::String("(?s)probe:(.*)END".into()),
        );
        table.insert("secretGroup".into(), toml::Value::Integer(1));
        table.insert("keywords".into(), toml::Value::Array(vec![]));
        let mut source = toml::Table::new();
        source.insert("rules".into(), toml::Value::Array(vec![rule]));
        let config = ConfigLoader::new()
            .load_toml(&toml::to_string(&source).unwrap())
            .unwrap();
        let engine = Engine::builder(config).build().unwrap();
        let samples: Vec<String> = SOURCE_FILTER_SAMPLES
            .iter()
            .map(|sample| String::from_utf8(text(sample)).unwrap())
            .collect();
        // The `true`, `false` and `null` predicate matches whole values only.
        for (value, expected) in samples.iter().map(|s| (s.as_str(), 0)).chain(
            ["Q7z9b2N4c6", "trueFixture", "xxfalsexx", "Fixturenull"]
                .into_iter()
                .map(|value| (value, 1)),
        ) {
            let input = format!("probe:{value}END");
            let result = engine.scan_fragment(
                &Fragment::builder(input.as_bytes()).start_line(0).build(),
                &ScanOptions::default(),
            );
            assert!(result.is_complete());
            assert_eq!(result.findings().len(), expected, "{id} {value}");
        }
    }
}

#[test]
fn source_path_predicates_are_isolated_from_embedded_global_policy() {
    for mut rule in selected_rules().into_iter().filter(|r| {
        r["id"]
            .as_str()
            .unwrap()
            .starts_with("rustleaks.association.")
    }) {
        let id = rule["id"].as_str().unwrap().to_owned();
        let table = rule.as_table_mut().unwrap();
        table.remove("required");
        table.remove("entropy");
        table.insert("skipReport".into(), toml::Value::Boolean(false));
        table.insert(
            "regex".into(),
            toml::Value::String("probe:(Q7z9b2N4c6)".into()),
        );
        table.insert("secretGroup".into(), toml::Value::Integer(1));
        table.insert("keywords".into(), toml::Value::Array(vec![]));
        let paths = table.get_mut("allowlists").unwrap().as_array_mut().unwrap();
        paths.retain(|allowlist| allowlist.get("paths").is_some());
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0]["paths"].as_array().unwrap().len(), 23);
        let mut source = toml::Table::new();
        source.insert("rules".into(), toml::Value::Array(vec![rule]));
        // Ordinary ConfigLoader starts with this isolated source, with neither
        // extend.useDefault nor a top-level inherited allowlist.
        let config = ConfigLoader::new()
            .load_toml(&toml::to_string(&source).unwrap())
            .unwrap();
        let engine = Engine::builder(config).build().unwrap();
        assert_eq!(engine.config().rules().len(), 1);
        let paths = SOURCE_PATHS.iter().map(|path| (*path, 0)).chain([
            ("bun.lock", 0),
            ("bun.lockb", 0),
            ("src/bun.lock", 0),
            ("src/bun.lockb", 0),
            ("src/settings.txt", 1),
            ("bun.lockx", 1),
            ("src/bun.lockx", 1),
        ]);
        for (path, count) in paths {
            let fragment = Fragment::builder(b"probe:Q7z9b2N4c6".as_slice())
                .start_line(0)
                .file_path(path)
                .build();
            let result = engine.scan_fragment(&fragment, &ScanOptions::default());
            assert!(result.is_complete());
            assert_eq!(result.findings().len(), count, "{id} {path}");
        }
    }
}

#[test]
fn actual_helper_captures_preserve_strict_and_inclusive_entropy_comparators() {
    let mut checks = Vec::new();
    let mut variants = Vec::new();
    for (parent, helper, input, secret) in HELPER_ENTROPY {
        let graph = GRAPHS.iter().find(|graph| graph.1 == *parent).unwrap();
        let ids = graph_ids(graph);
        let (_, algorithm, reject, threshold) = ENTROPY
            .iter()
            .find(|(rule, ..)| rule == helper)
            .unwrap_or_else(|| panic!("no entropy predicate for {helper}"));
        assert_eq!(
            config().rule(helper).unwrap().native_entropy(),
            Some((*algorithm, *reject, *threshold))
        );
        let input = text(input);
        let entropy = byte_entropy(&text(secret));
        for (threshold, expected) in [
            (entropy.next_down(), 1),
            (entropy, usize::from(*reject == "lt")),
            (entropy.next_up(), 0),
        ] {
            let mut rules = selected_rules();
            let rule = rules
                .iter_mut()
                .find(|r| r["id"].as_str() == Some(*helper))
                .unwrap();
            rule["entropy"]["threshold"] = toml::Value::Float(threshold);
            variants.push((rules, ids.clone()));
            checks.push((*helper, input.clone(), threshold, expected));
        }
    }
    for ((helper, input, threshold, expected), engine) in
        checks.into_iter().zip(custom_batch(variants))
    {
        let result = engine.scan_fragment(
            &Fragment::builder(input.as_slice()).start_line(0).build(),
            &ScanOptions::default(),
        );
        assert!(result.is_complete());
        assert_eq!(result.findings().len(), expected, "{helper} {threshold}");
    }
}

#[test]
fn batched_mutation_compilation_matches_isolated_compilation() {
    let graphs = GRAPHS;
    let unchanged: Vec<_> = graphs
        .iter()
        .map(|graph| (selected_rules(), graph_ids(graph)))
        .collect();
    for (graph, engine) in graphs.iter().zip(custom_batch(unchanged)) {
        // The shipped configuration records that it is the embedded default
        // and a custom compilation records no origin, so compare every other
        // part.
        let batched = engine.config();
        let shipped = config().select_rules(graph_ids(graph)).unwrap();
        assert_eq!(batched.origin(), None, "{}", graph.0);
        assert_eq!(
            shipped.origin(),
            Some(&ConfigOrigin::EmbeddedDefault),
            "{}",
            graph.0
        );
        assert_eq!(batched.title(), shipped.title(), "{}", graph.0);
        assert_eq!(batched.description(), shipped.description(), "{}", graph.0);
        assert_eq!(batched.extension(), shipped.extension(), "{}", graph.0);
        assert_eq!(batched.min_version(), shipped.min_version(), "{}", graph.0);
        assert_eq!(
            batched.requires_newer_version(),
            shipped.requires_newer_version(),
            "{}",
            graph.0
        );
        assert_eq!(batched.rules(), shipped.rules(), "{}", graph.0);
        assert_eq!(
            batched.ordered_rule_ids(),
            shipped.ordered_rule_ids(),
            "{}",
            graph.0
        );
        assert_eq!(batched.keywords(), shipped.keywords(), "{}", graph.0);
        assert_eq!(batched.allowlists(), shipped.allowlists(), "{}", graph.0);
    }
    // Mutate every graph parent in one shared compilation and compare the
    // first and last projections with isolated compilations of their variant.
    let changed = |graph: &Graph| {
        let mut rules = selected_rules();
        let rule = rules
            .iter_mut()
            .find(|r| r["id"].as_str() == Some(graph.1))
            .unwrap();
        rule.as_table_mut().unwrap().insert(
            "keywords".into(),
            toml::Value::Array(vec![toml::Value::String(
                "absent-association-keyword-97".into(),
            )]),
        );
        rules
    };
    let engines = custom_batch(
        graphs
            .iter()
            .map(|graph| (changed(graph), graph_ids(graph)))
            .collect(),
    );
    for index in [0, graphs.len() - 1] {
        let graph = &graphs[index];
        assert_eq!(
            engines[index].config(),
            custom(changed(graph), graph_ids(graph)).config(),
            "{}",
            graph.0
        );
    }
}

#[test]
fn parent_reports_omit_supports_while_core_redaction_preserves_its_contract() {
    for case in PRIMARY {
        let findings = scan(&graph_engines()[case.graph], case);
        let finding = &findings[0];
        let serialized = serde_json::to_value(finding).unwrap();
        assert!(
            serialized
                .as_object()
                .unwrap()
                .keys()
                .all(|key| !key.to_ascii_lowercase().contains("required"))
        );
        let redacted = finding.clone().redacted(100);
        assert_eq!(redacted.required_findings(), finding.required_findings());
        let removed = finding.clone().without_detected_secrets();
        for (support, cleaned) in finding
            .required_findings()
            .iter()
            .zip(removed.required_findings())
        {
            let explicit = serde_json::to_value(support).unwrap();
            assert_eq!(
                explicit["Secret"].as_str().unwrap().as_bytes(),
                support.secret().as_bytes()
            );
            for remaining in [
                cleaned.secret().as_bytes(),
                cleaned.match_text().as_bytes(),
                cleaned.line().as_bytes(),
            ] {
                assert!(
                    !remaining
                        .windows(support.secret().as_bytes().len())
                        .any(|value| value == support.secret().as_bytes())
                );
            }
        }
    }
}
