# Test support files

This page is for contributors who change the core tests. The integration
tests in `crates/rustleaks-core/tests/` and the rule file tests in
`crates/rustleaks-core/tests/rule_files/` include these files. The rule file
tests compile changed rule file text, which only the crate can do, so they
run in the crate's unit test target. `BUILD.bazel` lists which test gets
which file.

## Shared Rust modules

| File | Used by | Contents |
| --- | --- | --- |
| `native_harness.rs` | The five coverage tests below | The shipped rules, the shipped rules without some rules, and scan and range helpers for the JSON records |
| `rule_scan.rs` | `rule_files/provider_rules.rs`, `connection_rules.rs`, the two `*_rule_deltas.rs` tests, the five coverage tests and `generic_recall.rs` | Scan, range, entropy and ordinary one-rule engine helpers |
| `corpus.rs` | `allowlist.rs`, `composite_corpus.rs`, `detect_corpus.rs`, `session_corpus.rs` | The finding record of the corpora under `testdata/`, and JSON Lines and base64 helpers |
| `fuzz_profile.rs` | The core, sources and report fuzz targets, their `security_stress.rs` tests, some `rustleaks-sources` tests, and `xtask` fuzzing | Smoke and deep fuzz limits and the larger synthetic seeds |
| `*_cases.rs` | The rule file tests, `rule_precedence.rs` and, for the rule ID lists, `rule_files/provider_rules.rs` | Hand-written cases for each rule file |

## Coverage data

Each JSON file holds cases for rules in the Rustleaks rule files. The files
came from a script that is not in the repository, and no generator or check
in the repository writes them. Inputs and most expected values are base64.

A rule change that alters an expected value updates the affected records in
the same change as the rule. Work out each new value from the rule source and
keep the base64 encoding. Never regenerate expected values from scanner
output.

| File | Read by |
| --- | --- |
| `additional_coverage.json` | `rule_files/additional_coverage.rs`, `rule_precedence.rs` |
| `format_coverage.json` | `rule_files/format_coverage.rs`, `rule_precedence.rs` |
| `special_coverage.json` | `rule_files/special_coverage.rs`, `rule_precedence.rs` |
| `association_coverage.json` | `rule_files/association_coverage.rs`, `rule_precedence.rs` |
| `remaining_verified_rules.json` | `rule_files/remaining_verified_rules.rs`, `rule_precedence.rs` |

`benchmarks/comparison/harness/comparison_workloads/matrix.py` also reads the `cases` array
of all five files for the scanner comparison. Update it when you rename or move
one of them.

Each coverage test scans with the rules Rustleaks ships, in the order it loads
them (`ConfigLoader::new().load_default()`). To check what the other rules
find, it also scans with the shipped rules without the rules of its own file:
the rules of the `primary` cases in `additional_coverage.json` and
`format_coverage.json`, and the `selected_rule_ids` in the other three files.
The `before_*` fields of a case give what those other rules find.
