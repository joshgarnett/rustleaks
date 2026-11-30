# Testing

This page is for contributors. It explains how to run the tests, how to add
a test, and how the test data under `testdata/` is used.

## Rules for tests

- Ordinary tests are small and fast. A test that needs a large input, a long
  run or a lot of memory is an opt-in check: an ignored driver, a fuzz
  campaign or a performance workload. It is not part of `just test`.
- Write expected values by hand, from the specification of the behavior. For
  findings, spans, fingerprints, report fields, exit codes and error classes,
  never copy the current Rust output into the expected value.
- Include positive cases, negative cases and near misses. A negative case
  must fail if the rule or check becomes too broad.
- Every intended functional change has a test that fails when the behavior
  breaks.
- Use synthetic values or reviewed copied fixtures. Never use a live
  credential. Build a value that looks like a credential at run time, as
  [Synthetic secret values](#synthetic-secret-values) says. Never edit a
  copied fixture: keep its bytes, modes, symbolic links, provenance, hashes,
  licenses and attribution.
- Keep suspected findings and fuzz crash artifacts private until their
  contents are reviewed.
- Give each case a stable name.
- Keep functional assertions apart from timing. Timing measurements belong to
  the performance tools. See [Performance](performance.md).
- Do not add a second test for something that a maintained test already
  covers.

Help, usage, error wording, logs, the banner, summaries, and JSON key or
CSV column order are presentation, as the [repository
contract](../../AGENTS.md#repository-contract) says. A change to them
updates the test expectation, and a reviewer checks the new text against the
intent of the change.

## Synthetic secret values

Tests, examples, fuzz seeds and benchmarks use synthetic values only. When a
committed line holds a value that looks like a real credential, even a
synthetic one, GitHub push protection blocks the push and the CI self-scan
fails. The self-scan runs `rustleaks dir . --redact` over the checkout; see
[Repository self-scan](security-checks.md#repository-self-scan).

- Build a value that looks like a credential at run time, so that no
  committed line holds it whole. Join its parts, for example
  `format!("sk_live_{}", body)` in Rust or `"AKIA" + body` in JavaScript and
  Python, and make the body from repeated or computed characters.
- Do not write the value as a `key=` or `token=` style literal, which the
  generic rules report.
- In documentation only, a short example may show a whole synthetic value
  on one line with a `rustleaks:allow` comment, as the README example does.
  Push protection does not read that comment.
- Do not add a `.rustleaksignore` entry or a `.rustleaks.toml` allowlist path
  for a new test value. Such entries need the review that the self-scan
  section describes.
- Never use the unblock link that push protection offers. Change the test so
  that the push passes.

The recorded corpora and copied fixtures that `.github/secret_scanning.yml`
lists are the exception: both scans skip them by path.

## Running tests

Run all commands from the repository root.

| Need | Command |
| --- | --- |
| One test target | `bazelisk test //crates/rustleaks-core:engine_test` |
| One test function | `bazelisk test //crates/rustleaks-core:engine_test --test_arg=NAME` |
| All tests of one crate | `bazelisk test //crates/rustleaks-sources:all_tests` |
| The CLI corpus replay | `bazelisk test //crates/xtask:cli_regression_test` |
| Every first-party test | `just test` |
| Every test ten times, without the cache | `just flake-check` |
| Test files registered in Bazel | `cargo xtask build-system-check` |
| Quality corpus report | `just quality-eval` |
| Labeled inputs for scanner comparisons | `just compare-quality generate --out CACHE` (on Windows, `bazelisk run //benchmarks/comparison/harness:compare_quality -- generate --out CACHE`), see [Comparison quality inputs](comparison-quality.md) |

[Local workflow](../../CONTRIBUTING.md#local-workflow) says which broader
command each kind of change needs, including `just flake-check`, `just ci`
and `cargo xtask qualify`.

## Building the packages

To build the Python wheel for your platform and install it with pip, pick
the `release-bindings-*` configuration in `.bazelrc` that matches your
platform, for example on Linux x86_64 with glibc:

```sh
bazelisk build --config=release-bindings-linux-x86_64-gnu //release/python:wheel
python -m pip install bazel-bin/release/python/rustleaks-*.whl
```

To build the npm package and its addon:

```sh
bazelisk build //bindings/node:package //crates/rustleaks-ffi:rustleaks_node_addon
```

`bazel-bin/bindings/node/package/` then holds the files of the `rustleaks`
package. The package tests load the addon from Bazel's output.

## Adding a test

Integration tests live in `crates/<crate>/tests/<name>.rs`. Unit tests live
next to the code in `src/` and run in the crate's unit test target, for
example `//crates/rustleaks-core:rustleaks_core_unit_test`. They need no
registration.

The `rustleaks-core` tests that compile changed rule file text are in
`crates/rustleaks-core/tests/rule_files/`. Only the crate can compile rule
file text, so `src/lib.rs` includes that folder in its unit tests. Bazel
runs them as `//crates/rustleaks-core:rustleaks_core_rule_files_test`, and
`rustleaks_core_unit_test` skips them, so each target stays within its
test timeout. Add a file there as a module in `tests/rule_files/mod.rs`.
The
`rule_files_format_test` target checks the format of every file in the
folder; it needs no other registration.

To add an integration test file:

1. Register it in the crate's `BUILD.bazel` with
   `rustleaks_integration_test`. Most crates use a list of test names; add
   the name there. Give the test its own call when it needs extra
   `compile_data`, `srcs` or `data`. A file read with `include_str!` or
   `include_bytes!` must be listed in `compile_data`. A test that reads files
   under `testdata/` needs `//testdata:all` in `data`.
2. Add the target to the crate's `all_tests` suite. `just test` runs
   `//:test`, which lists every crate's `all_tests` suite, or its unit and
   doc test targets for crates without one.
3. Add the target to `_RUST_TARGETS` in the root `BUILD.bazel`, so that the
   format and Clippy checks cover it.

`cargo xtask build-system-check` fails when a file in `tests/` has no
`<name>_test` target in the crate's `all_tests` suite or in `_RUST_TARGETS`.
In `rustleaks-core`, `all_tests` is built from the grouped test lists in
`BUILD.bazel`, so add a new test to one list.

## Lint checks

These checks use pinned tools. `just check` runs the Rust ones, `just ci`
also runs the Go and JavaScript ones, and CI also runs `just actionlint`.

| Code | Check |
| --- | --- |
| Rust | `//:format` checks rustfmt formatting. `//:clippy` runs Clippy on the targets in `_RUST_TARGETS` and their first-party dependencies for the host, and fails on any warning. `//:platform_matrix` also runs Clippy on the CLI, the source libraries, the Node module and `xtask` for each of the eight targets |
| Go | `//bazel/go:go_checks_test`, part of `just test-go`, checks that every first-party Go file is formatted as gofmt formats it, with `go/format` of the standard library. It also runs `go vet` with the pinned Go SDK on the Go package and the dry-run program: for Windows, and on Linux and macOS for the host with cgo, which needs a C compiler named `cc` on Bazel's default `PATH`. To format the package, run `bazelisk run @rules_go//go -- fmt ./...` in `bindings/go/` |
| Workflows and shell | `just actionlint`, which CI runs in the Bazel acceptance job, checks the workflows with the pinned actionlint, which runs the pinned ShellCheck on their `run:` blocks. actionlint does not read local actions, so `cargo xtask actionlint` takes the `shell: bash` `run:` blocks of `.github/actions/*/action.yml` and checks them with the same ShellCheck and the options that actionlint uses, and also checks the `.sh` files. It downloads both tools into `target/xtask-tools/` and runs them only when their SHA-256 matches the pin |
| Python, CodeQL | No Python linter or type checker runs. CodeQL analyzes the Rust, Python and JavaScript code and the workflows; see [Security checks](security-checks.md) |
| JavaScript | The `js_typecheck_test` targets, part of `just test-node`, type check the `.cjs` and `.mjs` files with the pinned TypeScript that builds the package and `@types/node`, with `allowJs`, `checkJs` and `noEmit`. `bazel/node/javascript.tsconfig.json` sets strict mode, except that unannotated parameters and caught values are `any`. The package tests in `bindings/node/tests/` are not type checked yet: another change is rewriting them, and they are added to the check after it lands |

Ruff, a Python type checker such as mypy or pyright, and buildifier for the
Bazel files are not used. Adding one, like any new tool, needs maintainer
approval.

The `[workspace.lints]` table of the root `Cargo.toml` sets the Rust lint
levels: `missing_docs`, `clippy::all` and `clippy::pedantic` warn, and
`unsafe_code` is forbidden. `.bazelrc` applies the same levels to every
first-party Bazel target, and `cargo xtask build-system-check` fails when
the two differ. The crate roots forbid unsafe code themselves, because
`rustleaks-ffi` must allow it. `clippy.toml` holds the Clippy settings for
Cargo and Bazel. `rustc` also checks `missing_docs` in test builds, so a
test crate root needs a `//!` comment.

Suppress a lint only where a fix would make the code worse, with
`#[expect(lint, reason = "...")]`, which fails once the lint no longer
fires. Use `#[allow(lint, reason = "...")]` only where the lint fires in
some builds and not in others, such as a `#[path]` support module that each
test uses in part. The forks `rustleaks-bzip2`, `rustleaks-rar-codec` and
`rustleaks-sevenz` allow `clippy::pedantic` at their roots, so that their
code stays close to upstream.

## Test data

The [`testdata/` README](../../testdata/README.md) lists what each folder
holds, which tests read it, and how to regenerate the generated files.

Most corpora under `testdata/` hold cases that were recorded from Gitleaks
when Rustleaks started, with their expected outcomes. They are Rustleaks
test data: the expected outcomes are the expected Rustleaks behavior. A case
changes only with a reviewed change to the behavior it covers. Write the new
expected value from the intended behavior, never from the current output, and
add a [changelog entry](../../CONTRIBUTING.md#changelog) when the change
needs one.

The tests that read a corpus compare these fields exactly: rule IDs,
matches, secrets, locations, source and commit metadata, entropy, tags,
required findings, fingerprints, duplicates, ordering where specified,
suppression results, report fields and values, exit status and error
classes. The only normalization is ordering that the cases do not specify.

Report corpus tests compare exact report bytes. So they fix JSON key order
and CSV column order, even though that order is presentation. To change the
order, first change those tests to compare parsed fields.

### CLI corpus replay

`//crates/xtask:cli_regression_test` runs the Rustleaks binary on the
recorded CLI cases in `testdata/cli-corpus/`. Each case sets up a temporary
folder, runs one command line, and compares the exit status, findings,
reports, the severity, class and fields of each stderr event, whether a
usage block was printed, child process cleanup and the disclosure check. It
does not compare help, usage or message wording, which the tests in
`crates/rustleaks-cli/tests/` check.

## Platforms

The CI workflow (`.github/workflows/ci.yml`) has one native lane for each of
the eight required targets. It runs on every pull request, on every push to
`main`, and weekly. Each lane uses a GitHub-hosted runner with the target's
operating system and architecture:

| Targets | Runner |
| --- | --- |
| `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl` | `ubuntu-24.04` |
| `aarch64-unknown-linux-gnu`, `aarch64-unknown-linux-musl` | `ubuntu-24.04-arm` |
| `x86_64-apple-darwin` | `macos-15-intel` |
| `aarch64-apple-darwin` | `macos-15` |
| `x86_64-pc-windows-msvc` | `windows-2025` |
| `aarch64-pc-windows-msvc` | `windows-11-arm` |

Each lane checks the host architecture, builds `//:build` for the target
(including the feature-profile library targets), and runs `//:test`, which
contains every first-party test. The musl lanes run musl binaries on the
Ubuntu host. Bazel doc tests are marked incompatible on Windows and musl;
the Linux GNU and macOS lanes run them. `//release/node:verify_public_test`
is marked incompatible on Windows, where its script never runs, and needs
`bash`, `jq`, `openssl` and `tar` on Bazel's default `PATH` (`/bin`,
`/usr/bin` and `/usr/local/bin`). `//release/node:dist_tag_test` runs the
npm dist-tag rule with the pinned Node 24 and needs only `bash` on that
`PATH`. It is marked incompatible on Windows and musl, where its script
never runs. `//bazel/ci:retry_test` is marked incompatible on Windows too,
and needs `bash` and `curl` on that `PATH`. The workflow's `Required` job
fails unless every lane passes.

`//:test` includes the Go, Python and Node binding tests, so every lane runs
them natively:

- Go uses the Go SDK that `MODULE.bazel` pins. On Linux and macOS the tests
  link the FFI static library through cgo. On Windows they build without cgo
  and load the FFI DLL.
- Python uses the CPython builds that `MODULE.bazel` pins: 3.12 and 3.15 on
  every lane. The release dry run and weekly workflow also install the wheels
  on 3.13 and 3.14. The tests load the FFI shared library with `ctypes`.
- Node uses the Node 24 and 26 builds that `MODULE.bazel` pins, on all
  eight lanes. `//bindings/node:all_tests` runs the package tests on both
  lines, through the compiled package and the addon that Bazel built. Some
  of them use a test addon that can make a callback panic and hold a scan:
  on its worker before it starts, at a cancellation poll inside the engine,
  or after the engine finishes. A cancel, timeout or exit test then acts at
  a known point of the scan instead of after a measured time.
  `//crates/rustleaks-ffi:node_addon_test`
  calls both addons directly, and
  `//crates/rustleaks-ffi:node_api_signature_test` compares `src/node/sys.rs`
  with the Node-API headers of both lines. The consumer type check of the
  package declarations runs every TypeScript version that `MODULE.bazel`
  pins for it (the `consumer_typescript_*_test` targets in
  `bindings/node/BUILD.bazel`).
- On musl, the binding tests build for `//platforms:linux_<cpu>_musl_c`,
  which selects the LLVM toolchain's musl C library (see
  `bazel/musl_c.bzl`). The Go test programs are static musl executables.
  The Python and Node tests run a dynamic musl CPython or Node, so the musl
  lanes install the Ubuntu `musl` package, which provides the musl loader.
  The Node tests also get the pinned Alpine 3.21 runtime libraries, as the
  next item says.
- `//bazel/node:all_tests` checks the Node rules in `bazel/node/defs.bzl`
  with the Node 24 and 26 builds that `MODULE.bazel` pins. It compiles a
  small TypeScript package with the TypeScript version that builds the
  package, runs the output with `node --test`, and type checks a consumer
  with each pinned TypeScript version. The tests run the pinned Node, not a
  host Node. The musl Node builds need musl builds of `libgcc_s`, and the x86_64
  builds also `libstdc++` and `libatomic`, which the Ubuntu hosts lack.
  `MODULE.bazel` pins the Alpine 3.21 packages of these libraries, and the
  musl configs in `.bazelrc` set `--//bazel/node:musl_runtime=pinned`, which
  puts them on `LD_LIBRARY_PATH` of every Node test. The tests run on the
  host's musl loader, from the Ubuntu `musl` package.
  `--//bazel/node:musl_runtime=host` uses the host library path instead, and
  `none` skips the Node tests on musl.
- `//crates/rustleaks-ffi:linktest_test` links the FFI static library and a
  second Rust static library into one cgo program, on every lane but
  Windows.
- Differential tests compare the bindings with `rustleaks-core` at run
  time and store no expected values.
  `//crates/rustleaks-ffi:differential_test` scans the detection cases of
  the detect, allowlist, composite and decoder corpora and every generator
  sample with core and through the C ABI, and requires the same findings,
  completion and usage. `//crates/rustleaks-eval:binding_reference` runs a
  test-only tool that scans the fixture files, a few other `testdata` files
  and a file of all generator samples with every built-in rule through core.
  It also scans each text file with CRLF line breaks and without its final
  line break, and writes the findings as JSON. The Go `TestReferenceFindings`, the Python
  `reference_test` and `//bindings/node:reference_test` scan the same
  inputs and require the same findings in the same order.

The ARM64 musl Node builds come from Node's unofficial-builds site; every
other build is a nodejs.org release. Type checking does not depend on the
platform, so TypeScript 7, which ships one native compiler per platform,
runs only on Linux x86_64. Every other pinned TypeScript version runs on
every lane.

The release dry run, the weekly workflow and pull requests that change the
bindings or their packaging run `Binding Packages` on all eight lanes. They
build
a Go program from the packed `rustleaks-go` modules with the host C compiler
and install each wheel into a new virtual environment without network
access. They install the nine npm tarballs with the npm of each Node line
from a registry on 127.0.0.1 (`//release/node:consumer_test`). The consumer test
is not in `//:test`: it needs the tarballs of all eight targets, which exist
together only after the eight lanes, and npm's choice among them is what it
tests. npm decides the C library from the host, not from the Node that runs
it, and the musl lanes run a musl Node on a glibc Ubuntu host. So on musl
the consumer test installs with `--libc=musl`, and these lanes do not test
npm's own detection of musl. The [npm demo](releasing.md#npm-demo) in
Alpine does. See [Binding packages](release-checks.md#binding-packages).

Other CI jobs, such as `just ci` and the Cargo stable and MSRV checks, run
on `ubuntu-24.04` (`x86_64`) only.

`//:platform_matrix`, part of `just check`, compiles the libraries, the Node
module and `xtask` for each of the eight targets. It also runs Clippy on
the CLI, the source libraries, the Node module and `xtask` for each
target, so that their code for the other systems is linted too. Cross-compilation of the eight targets proves only
that the code compiles. It is not used to claim runtime support. The native lanes run the tests; they do
not measure performance or memory on each platform.

A support claim for a target needs native build, test, feature, example and
CLI evidence for that exact target.
