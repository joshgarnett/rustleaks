set default-list
set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

# Report required tools without changing the workspace.
doctor:
    just --version
    bazelisk version
    cargo --version
    rustc --version

# Check Rust formatting through Bazel.
format:
    bazelisk test //:format

# The rules_rust runner finds the Rust sources with a query by BAZEL_REAL.
# Format the Rust sources in place with the pinned rustfmt.
[unix]
fmt:
    BAZEL_REAL=bazelisk bazelisk run @rules_rust//:rustfmt

# The rules_rust runner finds the Rust sources with a query by BAZEL_REAL.
# Format the Rust sources in place with the pinned rustfmt.
[windows]
fmt:
    $env:BAZEL_REAL = "bazelisk"; bazelisk run @rules_rust//:rustfmt

# Run every first-party test represented in Bazel.
test:
    bazelisk test //:test

# Run the Go package tests and the static library link tests through Bazel.
test-go:
    bazelisk test //:go_tests

# Run the Python package tests and the upload script test through Bazel.
test-python:
    bazelisk test //:python_tests

# Run the Node package, Node addon, and Node and TypeScript rule tests through Bazel.
test-node:
    bazelisk test //:node_tests

# Run every first-party test ten uncached times to expose nondeterminism.
flake-check:
    bazelisk test --nocache_test_results --runs_per_test=10 //:test

# Check prose, local links and anchors, and documented and automation commands.
docs-check:
    bazelisk run //crates/xtask:xtask -- docs-check

# Evaluate the synthetic detection-quality corpus.
quality-eval:
    bazelisk run //crates/rustleaks-eval:rustleaks_quality -- evaluate

# Run the standard benchmark workloads with a Linux or macOS release build.
[unix]
perf-run:
    bazelisk run --config=release-opt --config=release-lto //crates/rustleaks-eval:rustleaks_perf

# Compare Rustleaks with other scanners. Output stays local.
[unix]
[positional-arguments]
compare *arguments:
    bazelisk run //benchmarks/comparison/harness:compare -- "$@"

# Generate or check the labeled quality corpus for the scanner comparison.
[unix]
[positional-arguments]
compare-quality *arguments:
    bazelisk run //benchmarks/comparison/harness:compare_quality -- "$@"

# Fetch, generate or check the workload sets for the scanner comparison.
[unix]
[positional-arguments]
compare-workloads *arguments:
    bazelisk run //benchmarks/comparison/harness:compare_workloads -- "$@"

# Run formatting, lint, documentation, build, and eight-target compile gates.
check: docs-check
    bazelisk test //:check

# Build the complete local Bazel acceptance suite in parallel, then run its tests one at a time.
ci: docs-check
    bazelisk build --build_tests_only //:ci
    bazelisk test --jobs=1 //:ci

# Build every fuzz target without running a campaign.
fuzz-build:
    bazelisk run //crates/xtask:xtask -- fuzz-build

# Replay fuzz corpora and run bounded smoke campaigns.
fuzz-smoke:
    bazelisk run //crates/xtask:xtask -- fuzz-smoke

# Run local fuzz campaigns and manage fuzz corpora.
[unix]
[positional-arguments]
fuzz *arguments:
    bazelisk run //crates/xtask:xtask -- fuzz "$@"

# Check advisories, dependency policy, and owned-code safety.
security:
    bazelisk run //crates/xtask:xtask -- security-check

# Run the bounded local deep security checks.
[unix]
[positional-arguments]
security-deep *arguments:
    bazelisk run //crates/xtask:xtask -- security-deep "$@"

# Check the pinned tools and downloads: their copies, URLs and newer releases.
pins:
    bazelisk run //crates/xtask:xtask -- pins check

# Package the engine and run clean external Cargo and Bazel consumers.
package-check:
    bazelisk run //crates/xtask:xtask -- package-check

# Run package checks and Cargo's locked no-upload publish dry run.
release-dry-run:
    bazelisk run //crates/xtask:xtask -- release-dry-run

# Regenerate Cargo, crate-universe, and Bazel module lockfiles together.
[unix]
deps-repin:
    cargo update --workspace
    cargo update --workspace --manifest-path crates/rustleaks-core/fuzz/Cargo.toml
    cargo update --workspace --manifest-path crates/rustleaks-sources/fuzz/Cargo.toml
    cargo update --workspace --manifest-path crates/rustleaks-report/fuzz/Cargo.toml
    cargo update --workspace --manifest-path crates/rustleaks-ffi/fuzz/Cargo.toml
    CARGO_BAZEL_REPIN=1 bazelisk query @crates//:srcs --lockfile_mode=update
    bazelisk mod deps --lockfile_mode=update
    git diff -- Cargo.lock cargo-bazel-lock.json MODULE.bazel.lock crates/rustleaks-core/fuzz/Cargo.lock crates/rustleaks-sources/fuzz/Cargo.lock crates/rustleaks-report/fuzz/Cargo.lock crates/rustleaks-ffi/fuzz/Cargo.lock

# Regenerate Cargo, crate-universe, and Bazel module lockfiles together.
[windows]
deps-repin:
    cargo update --workspace
    cargo update --workspace --manifest-path crates/rustleaks-core/fuzz/Cargo.toml
    cargo update --workspace --manifest-path crates/rustleaks-sources/fuzz/Cargo.toml
    cargo update --workspace --manifest-path crates/rustleaks-report/fuzz/Cargo.toml
    cargo update --workspace --manifest-path crates/rustleaks-ffi/fuzz/Cargo.toml
    $env:CARGO_BAZEL_REPIN = "1"; bazelisk query @crates//:srcs --lockfile_mode=update; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    bazelisk mod deps --lockfile_mode=update
    git diff -- Cargo.lock cargo-bazel-lock.json MODULE.bazel.lock crates/rustleaks-core/fuzz/Cargo.lock crates/rustleaks-sources/fuzz/Cargo.lock crates/rustleaks-report/fuzz/Cargo.lock crates/rustleaks-ffi/fuzz/Cargo.lock
