//! Small scan, range, entropy and one-rule engine helpers shared by the rule
//! tests.

use rustleaks_core::Engine;
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{ByteRange, Finding, FindingRange, Fragment, ScanOptions};
use rustleaks_core::native::NativePolicy;

/// Scans `bytes` from line 0 with default options and requires a complete
/// outcome.
pub fn scan(engine: &Engine, bytes: &[u8]) -> Vec<Finding> {
    scan_fragment(engine, &Fragment::builder(bytes).start_line(0).build())
}

/// Scans `bytes` at `path` from line 0 with default options and requires a
/// complete outcome.
pub fn scan_path(engine: &Engine, bytes: &[u8], path: &str) -> Vec<Finding> {
    scan_fragment(
        engine,
        &Fragment::builder(bytes)
            .start_line(0)
            .file_path(path)
            .build(),
    )
}

fn scan_fragment(engine: &Engine, fragment: &Fragment) -> Vec<Finding> {
    let result = engine.scan_fragment(fragment, &ScanOptions::default());
    assert!(result.is_complete());
    result.findings().to_vec()
}

/// The exact byte range `start..end`.
pub fn exact(start: usize, end: usize) -> FindingRange {
    FindingRange::Exact(ByteRange::new(start, end).unwrap())
}

/// `length` characters that repeat `alphabet` from its start.
pub fn cycle(alphabet: &str, length: usize) -> String {
    alphabet.chars().cycle().take(length).collect()
}

/// Shannon entropy over bytes, in bits per byte, as the
/// `byte-shannon-f64-v1` predicate defines it. The tests use it to check
/// that a fixture sits on a threshold.
#[allow(clippy::cast_precision_loss)] // Test inputs are far below 2^52 bytes.
pub fn byte_entropy(bytes: &[u8]) -> f64 {
    let mut histogram = [0usize; 256];
    for byte in bytes {
        histogram[usize::from(*byte)] += 1;
    }
    histogram
        .into_iter()
        .filter(|count| *count != 0)
        .map(|count| {
            let probability = count as f64 / bytes.len() as f64;
            -probability * probability.log2()
        })
        .sum()
}

/// The rule with `id` in the rule file `pack`.
pub fn pack_rule(pack: &str, id: &str) -> toml::Value {
    let pack: toml::Value = toml::from_str(pack).unwrap();
    pack["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("no rule {id}"))
        .clone()
}

/// An engine with only `rule`. The rule is compiled as the one rule of a rule
/// file on top of the default configuration, so the default global
/// allowlists apply to it.
pub fn one_rule_engine(rule: toml::Value) -> Engine {
    let id = rule["id"].as_str().unwrap().to_owned();
    let mut pack = toml::Table::new();
    pack.insert("rules".into(), toml::Value::Array(vec![rule]));
    let (config, _) = NativePolicy::builder()
        .with_pack("one-rule-test", &toml::to_string(&pack).unwrap())
        .unwrap()
        .compile()
        .unwrap();
    Engine::builder(config.select_rules([id.as_str()]).unwrap())
        .build()
        .unwrap()
}

/// An engine with only `rule`, compiled as an ordinary configuration without
/// the default global allowlists.
pub fn ordinary_engine(rule: toml::Value) -> Engine {
    let mut source = toml::Table::new();
    source.insert("rules".into(), toml::Value::Array(vec![rule]));
    Engine::builder(
        ConfigLoader::new()
            .load_toml(&toml::to_string(&source).unwrap())
            .unwrap(),
    )
    .build()
    .unwrap()
}
