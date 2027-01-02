//! Tests of the rule files that compile changed or new rule file text.
//!
//! Only the crate can compile rule file text, so these tests are part of the
//! unit tests of `rustleaks-core`. Apart from that compiler, they use the
//! public API through the name `rustleaks_core`, like the integration tests.

use rustleaks_core::Engine;
use rustleaks_core::config::CompiledConfig;

// The shared support modules, loaded once for all of these tests. Each test
// uses part of them.
#[allow(dead_code, reason = "shared test support; these tests use part of it")]
#[path = "../support/contextual_delta_cases.rs"]
mod contextual_delta_cases;
#[path = "../support/coverage_cases/mod.rs"]
mod coverage_cases;
#[allow(dead_code, reason = "shared test support; these tests use part of it")]
#[path = "../support/native_harness.rs"]
mod native_harness;
#[allow(dead_code, reason = "shared test support; these tests use part of it")]
#[path = "../support/provider_addition_cases.rs"]
mod provider_addition_cases;
#[allow(dead_code, reason = "shared test support; these tests use part of it")]
#[path = "../support/provider_rule_cases.rs"]
mod provider_rule_cases;
#[allow(dead_code, reason = "shared test support; these tests use part of it")]
#[path = "../support/rule_scan.rs"]
mod rule_scan;
#[allow(dead_code, reason = "shared test support; these tests use part of it")]
#[path = "../support/shared_delta_cases.rs"]
mod shared_delta_cases;

mod additional_coverage;
mod association_coverage;
mod contextual_rule_deltas;
mod format_coverage;
mod native_predicates;
mod provider_additions;
mod provider_rules;
mod remaining_verified_rules;
mod rule_file_format;
mod rule_overlaps;
mod shared_rule_deltas;
mod special_coverage;

/// The rules in `DEFAULT_CONFIG` followed by the rules of `files`, each the
/// text of a rule file, in order.
fn compile_rule_files(files: &[&str]) -> CompiledConfig {
    rustleaks_core::native::compile_rule_files(files).unwrap()
}

/// An engine with the rules of [`compile_rule_files`].
fn rule_file_engine(files: &[&str]) -> Engine {
    Engine::builder(compile_rule_files(files)).build().unwrap()
}

/// An engine with only `rule`. The rule is compiled as the one rule of a rule
/// file after the default configuration, so the default global allowlists
/// apply to it.
fn one_rule_engine(rule: toml::Value) -> Engine {
    let id = rule["id"].as_str().unwrap().to_owned();
    let mut file = toml::Table::new();
    file.insert("rules".into(), toml::Value::Array(vec![rule]));
    let config = compile_rule_files(&[&toml::to_string(&file).unwrap()]);
    Engine::builder(config.select_rules([id.as_str()]).unwrap())
        .build()
        .unwrap()
}
