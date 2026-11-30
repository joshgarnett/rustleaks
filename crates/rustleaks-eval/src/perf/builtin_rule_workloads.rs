//! Every built-in rule at library level, as a `rustleaks` scan loads them:
//! startup, keyword admission, a mixed input with plants, and shared-engine
//! worker scaling. Their IDs start with `builtin-rules-`.
//!
//! The other core workloads compile only the rules in `gitleaks.toml`. These
//! guard the scan paths that the Rustleaks rule files add: one shared keyword
//! pass, the allowlist compile cache, matcher construction on first use, and
//! the required-literal skip for keyword-less rules. Expected findings come
//! from the planted values and their byte offsets.

use std::hint::black_box;
use std::time::Instant;

use rustleaks_core::config::CompiledConfig;
use rustleaks_core::model::{Fragment, ScanOptions};
use rustleaks_core::{Engine, ScanControl, ScanOutcome};
use serde_json::json;

use super::source_scale_workloads::{FindingKey, GITHUB_RULE, key, token_row, verify_findings};
use super::suite_support::{
    DATABASE_URI_RULE, Lcg, Result, checked_github_token, database_uri, keyword_census, prose_line,
};
use super::worker_workloads::with_team;
use super::{Phase, elapsed, fingerprint, outcome_signature, phase};

pub(super) const WORKLOADS: &[&str] = &[
    "builtin-rules-startup",
    "builtin-rules-keywords",
    "builtin-rules-mixed",
    "builtin-rules-workers-1",
    "builtin-rules-workers-4",
    "builtin-rules-workers-8",
];

const KIB: usize = 1024;
/// Unit tests run the same generators over smaller inputs.
const SCALE: usize = if cfg!(test) { 16 } else { 1 };
const KEYWORD_BYTES: usize = 256 * KIB / SCALE;
const MIXED_BYTES: usize = 1024 * KIB / SCALE;
const WORKER_FRAGMENT_BYTES: usize = 64 * KIB / SCALE;
const WORKER_FRAGMENTS: usize = 64;
/// One plant of each kind per this many filler lines.
const PLANT_EVERY: usize = 64;

/// A scan input and its exact expected findings.
struct Input {
    bytes: Vec<u8>,
    expected: Vec<FindingKey>,
    plants: usize,
}

/// Lines of filler with a GitHub token row and a database URI row planted
/// every `PLANT_EVERY` lines. Columns follow the one-fragment rule: the first
/// line counts from 1, later lines from 2.
fn mixed_input(config: &CompiledConfig, size: usize) -> Result<Input> {
    let mut rng = Lcg::new(0x7061_636b);
    let mut bytes = Vec::with_capacity(size + 128);
    let mut filler = Vec::with_capacity(size);
    let mut expected = Vec::new();
    let mut line = 1_usize;
    let mut plants = 0_usize;
    while bytes.len() < size {
        let column = if line == 1 { 1 } else { 2 };
        if line % PLANT_EVERY == 2 {
            let token = checked_github_token(plants)?;
            expected.push(key(GITHUB_RULE, "", "", line, column, &token));
            bytes.extend_from_slice(&token_row(&token));
            plants += 1;
        } else if line % PLANT_EVERY == PLANT_EVERY / 2 {
            let (uri, password) = database_uri(plants);
            expected.push(key(DATABASE_URI_RULE, "", "", line, column, &password));
            bytes.extend_from_slice(&uri);
            bytes.push(b'\n');
            plants += 1;
        } else {
            let text = prose_line(&mut rng);
            filler.extend_from_slice(&text);
            bytes.extend_from_slice(&text);
        }
        line += 1;
    }
    keyword_census(config, &filler)?;
    expected.sort();
    Ok(Input {
        bytes,
        expected,
        plants,
    })
}

/// A small input with one GitHub token and one database URI.
fn startup_input(config: &CompiledConfig) -> Result<Input> {
    let mut rng = Lcg::new(0x7374_6172);
    let first = prose_line(&mut rng);
    keyword_census(config, &first)?;
    let token = checked_github_token(7)?;
    let (uri, password) = database_uri(7);
    let mut bytes = first;
    bytes.extend_from_slice(&token_row(&token));
    bytes.extend_from_slice(&uri);
    bytes.push(b'\n');
    let mut expected = vec![
        key(GITHUB_RULE, "", "", 2, 2, &token),
        key(DATABASE_URI_RULE, "", "", 3, 2, &password),
    ];
    expected.sort();
    Ok(Input {
        bytes,
        expected,
        plants: 2,
    })
}

/// Every keyword of the built-in rules that contains no other keyword, each
/// followed by a NUL byte and repeated. A bare keyword between NUL bytes is
/// too short for every rule pattern, so the keywords produce no finding. A
/// GitHub token row after the keywords is the one expected finding, so a scan
/// that skips the input cannot pass.
fn keyword_input(config: &CompiledConfig, size: usize) -> Result<Input> {
    let independent = config
        .keywords()
        .iter()
        .filter(|keyword| {
            !keyword.is_empty()
                && !config
                    .keywords()
                    .iter()
                    .any(|other| other != *keyword && keyword.contains(other.as_str()))
        })
        .collect::<Vec<_>>();
    let mut bytes = super::super::keyword_input(config, independent.len(), size)?;
    if !independent
        .iter()
        .all(|keyword| super::super::contains_bytes(&bytes, keyword.as_bytes()))
    {
        return Err("keyword input omits an independent keyword".into());
    }
    let token = checked_github_token(9)?;
    bytes.push(b'\n');
    let line = line_count(&bytes) + 1;
    bytes.extend_from_slice(&token_row(&token));
    Ok(Input {
        bytes,
        expected: vec![key(GITHUB_RULE, "", "", line, 2, &token)],
        plants: independent.len() + 1,
    })
}

#[expect(
    clippy::naive_bytecount,
    reason = "bounded fixture count outside timers"
)]
fn line_count(bytes: &[u8]) -> usize {
    bytes.iter().filter(|byte| **byte == b'\n').count()
}

fn validate(outcome: &ScanOutcome, expected: &[FindingKey]) -> Result<()> {
    if !outcome.is_complete() || outcome.termination().is_some() {
        return Err("built-in rule scan did not complete".into());
    }
    if outcome.usage().decoded_bytes() != 0 {
        return Err("built-in rule scan decoded bytes at depth 0".into());
    }
    verify_findings(outcome.findings(), expected)?;
    Ok(())
}

pub(super) fn run(id: &str, iterations: usize) -> Result<Vec<Phase>> {
    if !WORKLOADS.contains(&id) {
        return Err(format!("unknown built-in rule workload {id}").into());
    }
    if !(1..=super::MAX_ITERATIONS).contains(&iterations) {
        return Err("built-in rule iterations are outside representative bounds".into());
    }
    // The rule file text is static, so the timer covers only the loader's
    // parse and compile of every built-in rule.
    let identity = crate::default_rule_text();
    let start = Instant::now();
    let config = black_box(crate::default_config()?);
    let compile_ns = elapsed(start)?;
    let declared = crate::default_rules();
    if config.rules().len() != declared.rules
        || crate::rule_fingerprint(&config) != declared.fingerprint
    {
        return Err("the loader built other rules than the built-in rule files declare".into());
    }
    let rules = declared.rules;
    let input = if id == "builtin-rules-startup" {
        startup_input(&config)?
    } else if id == "builtin-rules-keywords" {
        keyword_input(&config, KEYWORD_BYTES)?
    } else if id == "builtin-rules-mixed" {
        mixed_input(&config, MIXED_BYTES)?
    } else {
        mixed_input(&config, WORKER_FRAGMENT_BYTES)?
    };
    let rule_ids = fingerprint(config.ordered_rule_ids().join("\0").as_bytes());
    let mut compile = phase(
        "config-parse-and-compile",
        1,
        compile_ns,
        identity.len() as u64,
        "config-bytes",
        identity,
        identity,
    );
    compile.outcome_fnv1a64.clone_from(&rule_ids);
    compile.counts = json!({"rules": rules, "loader": "load-default"});
    let start = Instant::now();
    let engine = black_box(Engine::builder(config).build()?);
    let mut construction = phase(
        "engine-construction",
        1,
        elapsed(start)?,
        rules as u64,
        "compiled-rules",
        identity,
        identity,
    );
    construction.outcome_fnv1a64 = rule_ids;
    if id.starts_with("builtin-rules-workers-") {
        return run_workers(
            id,
            iterations,
            &engine,
            &input,
            identity,
            vec![compile, construction],
        );
    }
    let fragment = Fragment::builder(input.bytes.clone()).start_line(1).build();
    let options = ScanOptions::builder().max_decode_depth(0).build();
    let mut phases = vec![compile, construction];
    for (name, count) in [("first-scan", 1), ("steady-scan", iterations)] {
        let mut result = phase(
            name,
            count,
            0,
            input.bytes.len() as u64,
            "input-bytes",
            &input.bytes,
            identity,
        );
        for _ in 0..count {
            let start = Instant::now();
            let outcome = black_box(engine.scan_fragment_controlled(
                black_box(&fragment),
                &options,
                &ScanControl::unlimited(),
            ));
            result.elapsed_ns += elapsed(start)?;
            // Validation and outcome destruction stay outside the timer.
            validate(&outcome, &input.expected)?;
            let signature = outcome_signature(&outcome);
            if result.outcome_fnv1a64 != fingerprint(&[]) && result.outcome_fnv1a64 != signature {
                return Err("built-in rule outcome changed between iterations".into());
            }
            result.outcome_fnv1a64 = signature;
            result.counts = json!({
                "workers": 1, "decode_depth": 0, "plants": input.plants,
                "work_units": outcome.usage().work_units(),
                "finding_records": outcome.usage().finding_records(),
            });
        }
        result.findings = input.expected.len() as u64;
        phases.push(result);
    }
    Ok(phases)
}

fn run_workers(
    id: &str,
    iterations: usize,
    engine: &Engine,
    input: &Input,
    identity: &[u8],
    mut phases: Vec<Phase>,
) -> Result<Vec<Phase>> {
    let workers: usize = id
        .rsplit('-')
        .next()
        .ok_or("missing worker count")?
        .parse()?;
    let fragments = (0..WORKER_FRAGMENTS)
        .map(|_| Fragment::builder(input.bytes.clone()).start_line(1).build())
        .collect::<Vec<_>>();
    let total = input.bytes.len() * WORKER_FRAGMENTS;
    with_team(
        engine,
        &[],
        workers,
        &fragments,
        ScanControl::unlimited(),
        |team| {
            let mut expected_signature = None;
            for (name, count) in [("first-scan", 1), ("steady-scan", iterations)] {
                let mut result = phase(
                    name,
                    count,
                    0,
                    total as u64,
                    "input-bytes",
                    &input.bytes,
                    identity,
                );
                for _ in 0..count {
                    let (elapsed_ns, signature) =
                        team.batch(|outcome| validate(outcome, &input.expected))?;
                    if expected_signature
                        .as_ref()
                        .is_some_and(|expected| expected != &signature)
                    {
                        return Err("built-in rule worker outcome changed across batches".into());
                    }
                    result.elapsed_ns = result
                        .elapsed_ns
                        .checked_add(elapsed_ns)
                        .ok_or("built-in rule worker elapsed time overflow")?;
                    result.outcome_fnv1a64.clone_from(&signature);
                    expected_signature = Some(signature);
                }
                result.findings = (input.expected.len() * WORKER_FRAGMENTS) as u64;
                result.counts = json!({
                    "workers": workers, "ownership": "shared", "fragments": WORKER_FRAGMENTS,
                    "fragment_bytes": input.bytes.len(), "decode_depth": 0,
                    "timer_includes": "command dispatch, scans, result collection",
                });
                phases.push(result);
            }
            Ok(phases)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rule_workloads_have_exact_outcomes_at_test_scale() {
        for id in WORKLOADS {
            let phases = run(id, 1).unwrap_or_else(|error| panic!("{id}: {error}"));
            assert_eq!(phases.len(), 4, "{id}");
            assert_eq!(phases[2].outcome_fnv1a64, phases[3].outcome_fnv1a64, "{id}");
        }
    }
}
