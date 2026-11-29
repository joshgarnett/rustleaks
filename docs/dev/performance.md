# Performance

This page is for contributors who measure or change performance. It explains
the performance tools, what each measurement includes, and how to keep and
share results. No result on this page is a portable speed guarantee.

## Rules for measurements

- Measure on a quiet host. Do not run builds, fuzzing or profiling at the
  same time. The tools do not control thermal state or other system load.
  Describe both with any results you publish.
- Freeze the workload definitions before you collect comparison runs, keep
  the normal controls, and run the measurements one after another.
- Reused-engine and first-scan phases need separate workloads before you
  compare them.
- CPU-time comparisons need their own timing scope. A CPU-time gain does not
  show a wall-time gain.
- Compare results only from the same host, target and build settings.
- Treat a run from a dirty working tree as information only. It is never a
  clean baseline.
- A faster scan that did not finish is not a result. Every workload checks
  its exact outcome, and a skipped input or a budget stop fails the run.
- No tool sets a time or memory limit. The tools report times and check
  outcomes. New phase-only timers need a new timing scope.
- Invalid arithmetic or protocol data is a failure, not a timing outlier to
  drop.
- Normal Bazel tests check the outcome of every workload, including report
  bytes. Timing is never part of `just test`.

## Commands

`just perf-run` builds the benchmark runner
`//crates/rustleaks-eval:rustleaks_perf` with the release settings, runs the
24 standard workloads once and prints JSON Lines. To run one standard
workload with a warmup and a fixed number of iterations, call the runner
directly:

```sh
bazelisk run --config=release-opt --config=release-lto //crates/rustleaks-eval:rustleaks_perf -- --workload default-one-keyword --warmup 1 --iterations 10
```

Iterations are 1 to 10 and warmup is 0 to 10. A warmup run prepares a new
engine, so it warms process setup and caches, not a kept engine. A workload
may reuse its engine across measured iterations. `--list` prints the
standard workload IDs.

## Standard workloads

The 24 standard workloads use the timing scope
`legacy-v1-includes-verification`. Their timers include finding or output
fingerprinting and, in some cases, dropping the outcome. Fixture preparation
and build steps are outside the timers. Report workloads count findings; scan
workloads count input bytes. Do not combine the two into one bytes per second
series.

The workloads named `default-*` use every built-in rule, as a scan does by
default. `gitleaks-compile` compiles only the Gitleaks-based rules in
`gitleaks.toml`. [Built-in rules](../user/built-in-rules.md) gives the rule
counts. The
`bm-*` workloads are the Gitleaks allowlist benchmarks and use the
`gitleaks.toml` allowlists.

To look for a speed or memory regression before a release, compare builds
with the [scanner comparison](comparison.md) harness, as described in
[Releasing](releasing.md).

Peak RSS is measured for a fresh process and includes setup and fixtures. It
is not a count of scan allocations. Source fixtures are newly written, so
their timings are not cold-disk results.

## Representative measurements

The representative workloads add timers for each operation. They keep the 24
standard workloads unchanged. Run them on their own, after all builds and
fuzzing on the host have stopped. The runner runs one workload per call, and
`--representative-list` prints the IDs:

```sh
bazelisk run --config=release-opt --config=release-lto //crates/rustleaks-eval:rustleaks_perf -- --representative --workload core-mixed-16-kib --iterations 100
```

- Steady iterations are 1 to 1,000 (default 25).
- Rows use schema 3, suite `representative-v1` and scope
  `representative-v1-operation-only`. They cannot be compared with the
  standard workload rows, and they have no thresholds.
- Core workloads report configuration parsing and compiling together,
  engine construction, the first scan in the process, and steady scans with
  the same engine.
- Fixture creation, expected results, hashing, validation and dropping the
  outcome are outside the timers. Each operation goes through `black_box`.
  Input, configuration and outcome fingerprints and exact work counts go with
  every row, and must be the same across samples.

### Workload groups

The base workloads cover core mixed, dense, minified, invalid UTF-8,
multiline and many-rule inputs; `core-default-*` controls with every
built-in rule; decode depth 0 and 5;
session merge; JSON and SARIF output; sources; Git; archives; and CLI
commands. Select them by ID, for example `core-mixed-16-kib`.

| Group | What it covers |
| --- | --- |
| `edges` | Long lines, many candidates, stopwords, invalid UTF-8, empty matches and percent decoding |
| `workers` | 12 MiB in 768 fragments on 1, 4 or 8 threads, with a shared engine or one clone per worker, and the rules in `gitleaks.toml` |
| `decode-report` | Decoder, baseline classification, report output and configuration compile operations |
| `source-scale` | 26 workloads for traversal, chunking, Git history shape, archive limits and CLI behavior |
| `gitleaks-rules` | The rules in `gitleaks.toml` at decode depth 0 on keyword, near-miss, Unicode, minified, realistic and contention inputs |
| `fragments` | JSON, log and invalid UTF-8 records in fragments from 16 KiB to 12 MiB, with the rules in `gitleaks.toml` |
| `packs` | The three Rustleaks rule files at library level: startup, keyword admission, mixed input and workers. |
| `cli-matrix` | Fresh CLI processes in `dir` and `git` modes on one generated repository |
| `dense` | Dense findings from 25,000 to 400,000 bytes, long lines and many findings |
| `git-shapes` | Git reader shapes: one huge hunk, many files, many branches, merges and renames |
| `filters` | Allowlist, stopword, capture group, composite rule and finding construction costs |

Expected findings, work counts, decoded bytes and limit issues come from the
fixture generators and the documented limits, never from scanner output.
The `gitleaks-rules`, `workers` and `fragments` work counts model the rules
in `gitleaks.toml`, which have one rule without keywords. The built-in rules
have 27 rules without keywords, so these groups use `gitleaks.toml` alone.
Small
negative controls make sure that a broken filter or an incomplete scan fails.

Notes for some groups:

- Run `core-decode-long-line-many-findings` only on a host with at least
  12 GiB of free memory.
- The `source-scale` fragment boundaries follow a model of `FileSource`: a
  100,000-byte read, then read-ahead through a 4,096-byte buffer until a blank
  line or 25,000 extra bytes. A file without line breaks gives one
  125,000-byte fragment and then 28,672-byte fragments.
- Archive workloads run through the archive test driver, because
  `rustleaks-eval` does not turn on the `archives` feature. Zstandard and
  bzip2 fixtures are hand-built zero runs, since no encoder is available
  without a new dependency.
- The `fragments` workloads end each fragment with one reviewed private-key
  sample. Every fragment must finish with one finding, no decoded bytes and
  no termination.

### Rule file, CLI, dense, Git and filter groups

These five groups are timed only by hand. Unit tests run every one of
them at a smaller size and check the exact outcome, so `just test` covers
them; timing stays manual. Planted values are synthetic GitHub tokens,
database URIs for the connections rule file and fixed literals for custom rules.
Before a run, a check fails if the filler text holds any keyword of the
selected configuration, so only plants can produce findings.

Each module lists its workloads and how their expected outcomes are built.
The shared generators are in `suite_support.rs`. All files are in
`crates/rustleaks-eval/src/perf/`:

| Group | Module |
| --- | --- |
| `packs` | `pack_workloads.rs` |
| `cli-matrix` | `cli_matrix_workloads.rs` |
| `dense` | `dense_workloads.rs` |
| `git-shapes` | `git_shape_workloads.rs` |
| `filters` | `filter_workloads.rs` |

Notes for running them:

- `cli-matrix` starts a fresh CLI process for each iteration. Phases without
  a profile pass `--jobs 1`, so their timings do not depend on the number of
  CPUs. Its size series writes 128 MiB to the system temporary folder.
- The `dense` shapes run at sizes from 25,000 to 400,000 bytes, smallest
  first in each iteration. The time ratio between neighboring sizes is near
  2 for linear growth.
- `memory-many-findings-scan` and `memory-many-findings-json` in `dense`
  differ only by the JSON report. Compare their peak RSS to see the memory
  that the JSON writer adds.
- `git-shapes` workloads report the Git reader alone and the reader with
  detection. The reader runs `git log`, so its phase covers the history walk
  and patch parsing together.

## Node package script

`bindings/node/perf.cjs` measures the Node package with its default
options. Bazel runs it as `//bindings/node:perf`, with the package and the
addon that Bazel built. Build it with a release configuration, because the
default build of the addon is not optimized:

```sh
bazelisk run --config=release-macos-aarch64 //bindings/node:perf
```

On another host, use its `release-bindings-` configuration from
`.bazelrc`, such as `release-bindings-linux-x86_64-gnu`. The script runs
each case in its own Node process, with 1 warmup and 3 measured runs, and
prints a Markdown table:

- the median and each run time of the case;
- the largest event-loop delay during the measured runs; and
- the peak resident memory of the process.

The cases are:

- 1,000 scans of 1 KiB of clean text, one after another;
- 4,000 such scans, with four times the worker count in flight;
- 10 MB of clean bytes, and 10 MB of non-ASCII text; and
- 50,000 findings of a one-rule configuration, on short lines and on one
  10 MB line. A case fails when its finding count is wrong.

The script then measures reads of a 4 KiB file while every worker of an
engine scans 10 MB, and the same reads with the thread pool idle, because
scans share Node's thread pool with file reads. Set `UV_THREADPOOL_SIZE` to
measure another pool size.

No test or CI job builds or runs the script, and it checks no time. Its
numbers describe the host that ran it.

## Keeping results

Raw runner output, profiles and hardware details stay on the local machine.
Review them before you share any part.
