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
| `coverage_cases/` | The five coverage tests below and `rule_precedence.rs` | The cases of the coverage tests, as Rust tables |
| `native_harness.rs` | The five coverage tests below | The shipped rules, engines with some of them, scans of a case, the allowlist engine and the budget checks |
| `rule_scan.rs` | `rule_files/provider_rules.rs`, `connection_rules.rs`, the two `*_rule_deltas.rs` tests, the five coverage tests and `generic_recall.rs` | Scan, range, entropy and ordinary one-rule engine helpers |
| `corpus.rs` | `allowlist.rs`, `composite_corpus.rs`, `detect_corpus.rs`, `session_corpus.rs`, and `git_corpus.rs` and `source_corpus.rs` in `rustleaks-sources` | The finding record of the corpora under `testdata/`, the Windows form of an archive path, and JSON Lines and base64 helpers |
| `fuzz_profile.rs` | The core, sources and report fuzz targets, their `security_stress.rs` tests, some `rustleaks-sources` tests, and `xtask` fuzzing | Smoke and deep fuzz limits and the larger synthetic seeds |
| `*_cases.rs` | The rule file tests, `rule_precedence.rs` and, for the rule ID lists, `rule_files/provider_rules.rs` | Hand-written cases for each rule file |

## Coverage cases

`coverage_cases/<name>.rs` holds the cases of `rule_files/<name>.rs`:

| File | Rules |
| --- | --- |
| `additional_coverage.rs` | Rules of the provider and connection rule files |
| `format_coverage.rs` | Credential format rules of the provider rule file |
| `special_coverage.rs` | Connection, YAML and credential-context rules, and the helper rules that they require |
| `association_coverage.rs` | Association rules, which report a secret with a nearby helper value, and the Packagist rules |
| `remaining_verified_rules.rs` | The Mapbox, Vercel and Bitwarden rules |

`coverage_cases/mod.rs` defines the format. A `Case` gives an input, its
path and decode depth, the number of findings of its rule, and `Found`
records with the expected secret, match, line, location and required
findings. A secret is found by searching the input for it; `Start` gives the
position when the secret occurs more than once. A match or line is a span of
the input. Inputs and expected texts are written in a small notation that
`coverage_cases::text` decodes at run time, so that no committed line holds a
whole value that looks like a credential. `mod.rs` describes the notation.

The cases were converted from JSON files that a script outside the
repository produced, keeping every expected value. No generator writes
them. A rule change that alters an expected value edits the affected cases
in the same change as the rule. Work out each new value from the rule
source, and never copy it from scanner output. When a value that you add is
reported by the self-scan, add a `\&` inside it.

`PRIMARY` holds one positive case for each rule that a test selects. Each
coverage test scans with the rules Rustleaks ships, in the order it loads
them (`ConfigLoader::new().load_default()`). To check what the other rules
find, it also scans with the shipped rules without the rules of its own
file: the rules of the `PRIMARY` cases in `additional_coverage.rs` and
`format_coverage.rs`, and `SELECTED_RULES` in the other three files. The
`before` and `overlap_before` fields of a case give what those other rules
find.

`benchmarks/comparison/harness/comparison_workloads/matrix.py` reads every
`&[Case]` table of the five files for the scanner comparison. Update it when
you rename or move one of them, or change the layout of a case.
