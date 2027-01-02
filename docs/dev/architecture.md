# Architecture

This page is for contributors. It describes the crates, how data moves
between them, and where to make common changes. For using the library, see
[Using rustleaks-core](../user/library.md).

## Design rules

- Detection is synchronous and works on bytes in memory. The engine reads no
  files, uses no async runtime, writes no logs and keeps no process-wide
  state.
- Detection starts no thread, with one exception. A pattern with more than
  200 opening parentheses compiles on a new thread with a 32 MiB stack, which
  the engine joins before the call returns; see [Regex
  compilation](engine-internals.md#regex-compilation-and-caches). Other
  patterns are checked on the thread that loads the configuration and
  compiled on the thread that runs the first search.
- An `Engine` is immutable, `Send` and `Sync`. Callers decide how to share it
  and how to schedule scans.
- `rustleaks-core` does not depend on the other Rustleaks crates, archives,
  Git, reports, the CLI, async or parallel runtimes, or native libraries. It
  works on bytes. Two conveniences read files: `Baseline::load(path)` and
  `config::FileSystemResolver`, which reads configuration files named by
  `[extend] path`. Callers that
  read their own input, such as the CLI, pass bytes instead.
- Regex, TOML and JSON parser types do not appear in the public API of
  `rustleaks-core`. A configuration parse or decode error holds a
  `config::TomlError`, which gives the line, column and message of the
  `toml` error. A baseline parse error holds a `session::BaselineJsonError`,
  which gives the line and column of the `serde_json` error.
- Owned crates forbid unsafe Rust, except `rustleaks-ffi`, which holds the
  C ABI and the Node-API addon. See
  [Dependencies](dependencies.md#unsafe-code-in-rustleaks-ffi).
- Every limit is explicit. See [Engine internals](engine-internals.md) and
  [Resource limits](../user/resource-limits.md).

## Crates

| Crate | Responsibility | Published |
| --- | --- | --- |
| `rustleaks-core` | Configuration, regex, keywords, decoding, detection, findings, sessions and the Rustleaks rule files | Yes, on crates.io |
| `rustleaks-sources` | Files, directories, standard input, archives, Git, links to findings, cancellation and the bounded source runner | No |
| `rustleaks-report` | JSON, CSV, JUnit, SARIF and safe template reports | No |
| `rustleaks-cli` | The `rustleaks` command: arguments, configuration discovery, running a scan, output and exit codes | No |
| `rustleaks-ffi` | The private C ABI that the Go and Python bindings call: options, engines, scans, results, errors and cancellation, with `include/rustleaks.h`. With the `node` feature, also the Node-API addon of the Node package | No |
| `rustleaks-eval` | Quality evaluation and performance workloads | No |
| `xtask` | Repository checks, generators, release, security and fuzz tools | No |
| `rustleaks-bzip2`, `rustleaks-rar-codec`, `rustleaks-sevenz` | Safe forks of archive decoders, used only by `rustleaks-sources` (and `rustleaks-sevenz` uses `rustleaks-bzip2`) | No |

Dependencies point one way:

- `rustleaks-sources` and `rustleaks-report` depend on `rustleaks-core`.
- `rustleaks-cli` and `rustleaks-eval` depend on all three.
- `rustleaks-ffi` depends only on `rustleaks-core`.
- `xtask` depends on no other Rustleaks crate.

Nothing depends on `rustleaks-cli`, `rustleaks-ffi`, `rustleaks-eval` or
`xtask`, so `rustleaks-core` never builds the unsafe code of the C ABI or the
addon. `just security` checks that the normal dependency graph of
`rustleaks-core` holds no other Rustleaks crate.

The archive decoders sit behind the `archives` feature of
`rustleaks-sources`. No decoder type crosses the source API, and no decoder
enters `rustleaks-core`. RAR2 uses the registry crate `compcol` privately. See
[Dependencies](dependencies.md) for why the forks exist.

## Data flow

A scan moves through these stages:

```text
configuration TOML
      |
      v
  ConfigLoader ---> compiled configuration ---> Engine
                                                  ^
  Source (file, directory, archive, Git) ---> Fragment
                                                  |
                                                  v
                                         ScanOutcome (findings)
                                                  |
                                                  v
                     SessionPolicy and ScanSession (ignores, baseline, dedupe)
                                                  |
                                                  v
                                   Reporter (JSON, CSV, JUnit, SARIF, template)
```

The CLI connects these stages. A library user can use only the parts they
need, for example the engine alone.

### Workspace, CLI and tools

The workspace root owns package policy and validation. The CLI is a thin
consumer of the libraries. `rustleaks-eval` and `xtask` are test and
maintenance tools. They are never published.

### Configuration

`rustleaks-core` parses TOML into a validated, immutable compiled
configuration (`config` module). The built-in rules are built into the
crate: the Gitleaks-based rules in
`crates/rustleaks-core/default/gitleaks.toml`, which started from the
Gitleaks default configuration, and the Rustleaks rule files beside it. The
Rustleaks rule files load through the rule file loader in `native.rs`,
which adds stricter validation before the normal loader runs. `ConfigLoader`
adds all of them to the Gitleaks-based rules. Regex types stay private.

### Detection and decoding

The engine (`engine.rs`) scans one `Fragment` with `ScanOptions` and an
optional `ScanControl`. For each rule it applies keywords, the regex, entropy,
allowlists, required (composite) rules and location mapping. The decoder
(`decoder/`) finds Base64, hex, percent and Unicode escape candidates and
scans the decoded bytes again, up to the decode depth. The result is a
`ScanOutcome`: complete, or partial with a structured termination.

### Regex

The regex frontend (`regex/`) translates Go regex syntax to the private
`regex-automata` backend. It is private to `rustleaks-core`.

### Sources

A source (`Source` trait in `rustleaks-sources/src/source.rs`) produces
fragments and structured `SourceIssue` values. `SourceRunner` can scan
fragments on several worker threads with bounded queues and optional budgets.
It submits only fragments that finished scanning to a session. Complete-target
mode reads each eligible input to the end before scanning it. Git processes
and the construction of links to findings (`scm.rs`) also live in
`rustleaks-sources`.

### Findings and reports

The core owns the finding model (`model.rs`) and sessions (`session.rs`).
Sessions apply ignore files, baselines, fingerprints and deduplication across
fragments. The core parses ignore files and baselines from bytes, and the CLI
reads those files. For library users, `Baseline::load(path)` reads a
baseline file and parses it. `rustleaks-report` writes findings through the
`Reporter` trait. It does not change detection state.

### C ABI

`rustleaks-ffi` is the C ABI that the Go and Python bindings call. It copies
each input into a `Fragment` and scans it with
`Engine::scan_fragment_with_scratch`. A `SessionPolicy` gives each finding
its fingerprint and drops the findings that the engine's ignore files and
baseline cover. The library returns the outcome as views of pointers and
lengths, which the wrappers copy before they free the result. It builds
each engine on a new thread with an 8 MiB stack. By default it also runs
scans on threads that the engine owns, with the same stack. A caller such as a Go program on musl can call it on a thread with a
128 KiB stack, which is too small for some patterns. `crates/rustleaks-ffi/include/rustleaks.h` declares the
ABI, and a unit test checks it against the exports. The ABI is private: a
wrapper ships with a library of the same version and checks the exact ABI
number.

### Go and Python packages

The Go package in `bindings/go/` and the Python package in
`bindings/python/` call the C ABI. Each checks the ABI number of the library
it loads.

- Go: `call_cgo.go` calls the static library through cgo on Linux and
  macOS, and `call_windows.go` loads the DLL with `syscall` on Windows. The
  package keeps its own copy of the header in `bindings/go/rustleaks.h`.
  `abi.go` holds the ABI number, and `library.go` loads the library once and
  checks it. The public API is in `engine.go`,
  `options.go`, `finding.go`, `redact.go` and `errors.go`.
- Python: `src/rustleaks/_native.py` declares every export and struct with
  `ctypes` and holds the ABI number. The public API is in `_engine.py`,
  `_types.py`, `_redact.py` and `_errors.py`, and `__init__.py` exports
  it.

See [Using Rustleaks from Go](../user/go.md) and [Using Rustleaks from
Python](../user/python.md).

### Node addon

The Node package has two parts. The TypeScript code in `bindings/node/src/`
is the public API: it reads and checks every option, queues scans for each
engine, loads the addon of the platform package and builds every value and
error that users see. The addon is the `node` module of `rustleaks-ffi`,
built from the same crate root with the `node` feature:

- `src/node/sys.rs` declares the Node-API functions and the system
  functions for the image pin and the Windows lookup.
- `src/node/glue.rs` registers the addon and holds the native functions,
  the work callbacks and the finalizers.
- `src/node/options.rs` turns the option slots into engine options and
  scan arguments, and `src/node/pack.rs` packs the findings of a scan into
  one buffer, which `bindings/node/src/result.ts` reads. Both are safe Rust
  and also build without the feature.

The addon runs engine builds and scans on Node's thread pool, with the
caller-thread option of the C ABI, and starts no threads. Bazel builds
`//crates/rustleaks-ffi:rustleaks_node`, the shipped addon, and
`rustleaks_node_test`, which adds test hooks with the `node-test-hooks`
feature. `rustleaks_node_addon` and `rustleaks_node_test_addon` copy them
to `.node` files, and `rustleaks_node_compile_check` compiles the module for
every target of the platform matrix. `//bindings/node:package` builds the
package from the TypeScript code. The Node rules are in
`bazel/node/defs.bzl`. See [Using Rustleaks from Node.js](../user/node.md).

## Names

The project uses the name `rustleaks`, including the tool name in SARIF and
JUnit reports. Gitleaks names stay only as legacy names and where existing
files need them: configuration fields, `.gitleaks.toml`, `.gitleaksignore`,
`gitleaks:allow`, `GITLEAKS_CONFIG`, legacy flags, report field names,
historical evidence, fixture identity and attribution. These names do not
identify the product.

## Where to add things

### A detection rule

- A change to the Gitleaks-based rules follows [Changing the Gitleaks-based
  rules](rule-authoring.md#changing-the-gitleaks-based-rules).
- Add a new rule to a Rustleaks rule file. See [Changing a rule
  file](rule-authoring.md#changing-a-rule-file).
- Engine behavior that rules depend on, such as a new predicate, belongs in
  `rustleaks-core` with tests in `crates/rustleaks-core/tests/`.

### A source

1. Implement `Source` in `rustleaks-sources`. Emit owned fragments and
   structured issues. Check the cancellation token between bounded steps.
2. Give every buffer, count and child process an explicit limit. Return a
   typed issue or error when a limit is reached.
3. Export the type from `crates/rustleaks-sources/src/lib.rs`. Keep
   dependency types private. Put new codecs behind the `archives` feature.
4. Connect it in `crates/rustleaks-cli/src/source.rs` if the CLI needs it.
5. Add tests under `crates/rustleaks-sources/tests/` and register them. See
   [Testing](testing.md#adding-a-test).
6. Update [Engine internals](engine-internals.md), the
   [threat model](threat-model.md) and, for new dependencies,
   [Dependencies](dependencies.md).

### A report format

1. Add a module in `crates/rustleaks-report/src/` that implements
   `Reporter`.
2. Export it from `crates/rustleaks-report/src/lib.rs`.
3. Accept the format name in `crates/rustleaks-cli/src/output.rs` and add it
   to `REPORT_FORMATS` in `crates/rustleaks-cli/src/cli_spec.rs`.
4. Add tests in `crates/rustleaks-report/tests/reporters.rs` with expected
   output written by hand, and a CLI test in
   `crates/rustleaks-cli/tests/cli/reports.rs`.
5. Document the format in the user [reports guide](../user/reports.md).

### A C ABI function or field

1. Add the export to `crates/rustleaks-ffi/src/exports.rs` or the field to
   `abi.rs`. Keep the detection logic in `rustleaks-core` and the conversion
   in `handles.rs`.
2. Declare it in `crates/rustleaks-ffi/include/rustleaks.h`. The header
   test fails until the names, parameter types, constants and struct layouts
   match. Copy the header to `bindings/go/rustleaks.h`; a Go test fails
   while the two differ.
3. Raise `ABI_VERSION` in `abi.rs` when a function, a layout or the meaning
   of a value changes. Raise the same number in `abiVersion` in
   `bindings/go/abi.go` and `ABI_VERSION` in
   `bindings/python/src/rustleaks/_native.py`.
4. Use the change in the Go and Python packages. In Go, add the
   compile-time checks in `bindings/go/call_cgo.go`: an offset line, a size
   line and a `sameTypes` line in `abiFieldTypes` for each new field, and a
   line for each new constant. A Go test fails when a field has no offset,
   size or type line. Add each new constant to `headerConstants` in
   `bindings/go/abi_test.go`. Declare a new export or field in
   `_native.py`.
   The Node addon is built from the same crate and
   may export these functions, but the Node package does not call them.
5. Add unit tests, extend the fuzz harness in `harness.rs` and, for a
   behavior that every binding must share, add a case to
   [`testdata/bindings/`](../../testdata/bindings/README.md).

### A Node option or native function

1. Read and check the option in `bindings/node/src/options.ts`, and pass it
   to the addon as a number in an option slot. `src/node/options.rs` reads
   the slots, and the slot rules in `src/node/harness.rs` check them for
   the `node_options` fuzz target.
2. A new native function goes in `register` in `src/node/glue.rs` and in
   the `Addon` interface in `bindings/node/src/loader.ts`. A new or changed
   native function, or a change to its arguments, raises `NATIVE_ABI` in
   both files. A new Node-API function goes in the `node_api!` block of
   `src/node/sys.rs` and in `node_api.bzl`; a unit test checks that both
   name the same functions, and `node_api_signature_test` checks the
   signature against the Node headers.
3. A change to the result buffer changes `src/node/pack.rs`, the layout
   reader in `src/node/harness.rs` and `bindings/node/src/result.ts`
   together and raises `FORMAT_VERSION` and `RESULT_FORMAT`.
4. Add tests under `bindings/node/tests/`, and document the option in
   `bindings/node/README.md`.

### A CLI flag

1. Parse the flag in `crates/rustleaks-cli/src/args.rs` and store it in
   `Options`.
2. Add it to the command table in `crates/rustleaks-cli/src/cli_spec.rs`.
   Help, usage and shell completion are built from this table. Unit tests
   check that every flag in the table parses.
3. Use the value in `run.rs`, `source.rs`, `config.rs` or `output.rs`.
4. Add tests in the matching topic file under `crates/rustleaks-cli/tests/cli/`.
   Write the expected exit code, findings and output by hand.
5. Document the flag in the user
   [command reference](../user/cli-reference.md).

A new flag must not change the meaning of an existing flag, including a
legacy Gitleaks flag. See the
[repository contract](../../AGENTS.md#repository-contract).
