//! Shared helpers for the rule file coverage tests: the shipped rules,
//! engines with some of them, scans of the cases in `coverage_cases`,
//! allowlist and budget checks.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::OnceLock;

use rustleaks_core::config::{
    CONNECTION_RULES_V1, CompiledConfig, ConfigLoader, PROVIDER_RULES_V1, RawConfig,
};
use rustleaks_core::model::{Finding, Fragment, Location, ScanOptions};
use rustleaks_core::{Engine, ScanBudget, ScanControl};

use super::compile_rule_files;
use super::coverage_cases::Case;

/// The rules Rustleaks ships, in the order it loads them: the default rules,
/// then the extra, providers and connections rule files.
pub fn shipped_config() -> &'static CompiledConfig {
    static CONFIG: OnceLock<CompiledConfig> = OnceLock::new();
    CONFIG.get_or_init(|| ConfigLoader::new().load_default().unwrap())
}

/// An engine with the shipped rules.
pub fn shipped() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| Engine::builder(shipped_config().clone()).build().unwrap())
}

/// An engine with the shipped rules that have the IDs `ids`.
pub fn selected<'a>(ids: impl IntoIterator<Item = &'a str>) -> Engine {
    Engine::builder(shipped_config().select_rules(ids).unwrap())
        .build()
        .unwrap()
}

/// An engine with the shipped rules without the rules in `removed`, in
/// report order. Every removed ID must be a shipped rule.
pub fn without_rules<'a>(removed: impl IntoIterator<Item = &'a str>) -> Engine {
    let config = shipped_config();
    let removed: BTreeSet<&str> = removed.into_iter().collect();
    for id in &removed {
        assert!(config.rule(id).is_some(), "{id} is not a rule");
    }
    let kept = config
        .select_rules(
            config
                .ordered_rule_ids()
                .iter()
                .map(String::as_str)
                .filter(|id| !removed.contains(id)),
        )
        .unwrap();
    assert_eq!(kept.rules().len() + removed.len(), config.rules().len());
    Engine::builder(kept).build().unwrap()
}

/// Scans with default options and requires a complete outcome.
pub fn scan(engine: &Engine, bytes: &[u8], path: &str) -> Vec<Finding> {
    scan_with_depth(engine, bytes, path, 0)
}

/// Scans with `max_decode_depth` and requires a complete outcome.
pub fn scan_with_depth(
    engine: &Engine,
    bytes: &[u8],
    path: &str,
    max_decode_depth: usize,
) -> Vec<Finding> {
    let result = engine.scan_fragment(
        &fragment(bytes, path),
        &ScanOptions::builder()
            .max_decode_depth(max_decode_depth)
            .build(),
    );
    assert!(result.is_complete(), "{path}");
    result.findings().to_vec()
}

/// Scans the input of `case` at its path and decode depth.
pub fn scan_case(engine: &Engine, case: &Case) -> Vec<Finding> {
    scan_with_depth(engine, &case.bytes(), case.path, case.depth)
}

/// A fragment of `bytes` at `path`, from line 0.
pub fn fragment(bytes: &[u8], path: &str) -> Fragment {
    Fragment::builder(bytes)
        .start_line(0)
        .file_path(path)
        .build()
}

/// Findings of one rule, in scan order.
pub fn for_rule<'a>(findings: &'a [Finding], rule: &str) -> Vec<&'a Finding> {
    findings
        .iter()
        .filter(|finding| finding.rule_id().as_bytes() == rule.as_bytes())
        .collect()
}

/// Start line, end line, start column and end column.
pub fn coordinates(value: Location) -> [usize; 4] {
    [
        value.start_line(),
        value.end_line(),
        value.start_column(),
        value.end_column(),
    ]
}

/// The rules with the IDs `ids` from the provider and connection rule files,
/// in the order of the files.
pub fn rule_tables(ids: &[&str]) -> Vec<toml::Value> {
    let rules: Vec<toml::Value> = [PROVIDER_RULES_V1, CONNECTION_RULES_V1]
        .into_iter()
        .flat_map(|text| {
            let file: toml::Value = toml::from_str(text).unwrap();
            file["rules"].as_array().unwrap().clone()
        })
        .filter(|rule| ids.contains(&rule["id"].as_str().unwrap()))
        .collect();
    assert_eq!(rules.len(), ids.len());
    rules
}

/// An engine with `rules`, each with `allowlist` added, compiled as a rule
/// file after the default rules. The engine has only the rules `ids`.
pub fn allowlisted_engine(rules: &[toml::Value], allowlist: &toml::Value, ids: &[&str]) -> Engine {
    let mut rules = rules.to_vec();
    for rule in &mut rules {
        rule.as_table_mut()
            .unwrap()
            .entry("allowlists")
            .or_insert_with(|| toml::Value::Array(Vec::new()))
            .as_array_mut()
            .unwrap()
            .push(allowlist.clone());
    }
    let mut file = toml::Table::new();
    file.insert("rules".into(), toml::Value::Array(rules));
    let compiled = compile_rule_files(&[&toml::to_string(&file).unwrap()]);
    Engine::builder(compiled.select_rules(ids.iter().copied()).unwrap())
        .build()
        .unwrap()
}

/// An engine with only the rules and allowlists of `file`, compiled as an
/// ordinary configuration without the default rules.
fn ordinary_engine(file: &toml::Table) -> Engine {
    let raw: RawConfig = toml::from_str(&toml::to_string(file).unwrap()).unwrap();
    Engine::builder(ConfigLoader::new().compile(raw).unwrap())
        .build()
        .unwrap()
}

/// Checks global allowlists on an ordinary configuration that holds `rule`,
/// the rule of `case`, and an unrelated rule that never matches. A
/// `targetRules` allowlist for `secret` removes the finding only when it
/// names `rule`, and a commit allowlist removes it only for its commit.
/// `label` names the unrelated rule and the commits.
pub fn assert_global_allowlists(rule: &toml::Value, case: &Case, secret: &[u8], label: &str) {
    let neighbor_id = format!("unrelated-{label}-control");
    let mut neighbor = toml::Table::new();
    neighbor.insert("id".into(), toml::Value::String(neighbor_id.clone()));
    neighbor.insert(
        "regex".into(),
        toml::Value::String(format!("NEVER_A_{}_CREDENTIAL", label.to_ascii_uppercase())),
    );
    for (target, count) in [(case.rule, 0), (neighbor_id.as_str(), 1)] {
        let mut predicate = toml::Table::new();
        predicate.insert(
            "targetRules".into(),
            toml::Value::Array(vec![toml::Value::String(target.into())]),
        );
        predicate.insert("regexTarget".into(), toml::Value::String("secret".into()));
        predicate.insert(
            "regexes".into(),
            toml::Value::Array(vec![toml::Value::String(exact_pattern(secret))]),
        );
        let mut file = toml::Table::new();
        file.insert(
            "rules".into(),
            toml::Value::Array(vec![rule.clone(), toml::Value::Table(neighbor.clone())]),
        );
        file.insert(
            "allowlists".into(),
            toml::Value::Array(vec![toml::Value::Table(predicate)]),
        );
        assert_eq!(
            scan_case(&ordinary_engine(&file), case).len(),
            count,
            "{} {target}",
            case.name
        );
    }
    let commit = format!("synthetic-{label}-commit");
    let mut predicate = toml::Table::new();
    predicate.insert(
        "commits".into(),
        toml::Value::Array(vec![toml::Value::String(commit.clone())]),
    );
    let mut file = toml::Table::new();
    file.insert("rules".into(), toml::Value::Array(vec![rule.clone()]));
    file.insert(
        "allowlists".into(),
        toml::Value::Array(vec![toml::Value::Table(predicate)]),
    );
    let engine = ordinary_engine(&file);
    let input = case.bytes();
    for (commit, count) in [(commit, 0), (format!("synthetic-{label}-neighbor"), 1)] {
        let fragment = Fragment::builder(input.as_slice())
            .start_line(0)
            .file_path(case.path)
            .commit(commit.as_str())
            .build();
        let outcome = engine.scan_fragment(&fragment, &ScanOptions::default());
        assert!(outcome.is_complete());
        assert_eq!(outcome.findings().len(), count, "{} {commit}", case.name);
    }
}

/// A regex that matches exactly `text`, with every byte escaped.
pub fn exact_pattern(text: &[u8]) -> String {
    let mut pattern = String::from("^");
    for byte in text {
        write!(pattern, "\\x{byte:02x}").unwrap();
    }
    pattern.push('$');
    pattern
}

/// The smallest budgets: no work unit, no collected span, no finding record
/// and one byte of finding payload. Each stops a scan that has a finding.
pub fn smallest_budgets() -> [ScanBudget; 4] {
    [
        ScanBudget::unlimited().max_work_units(0),
        ScanBudget::unlimited().max_collected_spans(0),
        ScanBudget::unlimited().max_finding_records(0),
        ScanBudget::unlimited().max_finding_payload_bytes(1),
    ]
}

/// Requires that a scan of `fragment` with each of `budgets` stops before it
/// completes and reports nothing.
pub fn assert_budgets_stop(
    engine: &Engine,
    fragment: &Fragment,
    options: &ScanOptions,
    budgets: &[ScanBudget],
    name: &str,
) {
    for budget in budgets {
        let result = engine.scan_fragment_controlled(
            fragment,
            options,
            &ScanControl::unlimited().with_budget(*budget),
        );
        assert!(!result.is_complete(), "{name} {budget:?}");
        assert!(result.findings().is_empty(), "{name} {budget:?}");
    }
}

/// The findings of a complete scan of `fragment` with a target size limit.
pub fn within_target_size(engine: &Engine, fragment: &Fragment, size: usize) -> Vec<Finding> {
    let result = engine.scan_fragment(
        fragment,
        &ScanOptions::builder().max_target_bytes(Some(size)).build(),
    );
    assert!(result.is_complete());
    result.findings().to_vec()
}
