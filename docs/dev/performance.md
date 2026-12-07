# Performance

This page is for contributors who measure or change performance. It says how
to analyze the speed and memory use of Rustleaks: which build and input to
use, how to measure, how to compare two builds, how to find hot spots, and
how to record the results. No result on this page is a portable speed
guarantee.

Contents:

1. [Rules for measurements](#rules-for-measurements)
2. [An analysis step by step](#an-analysis-step-by-step)
3. [Builds](#builds)
4. [Inputs](#inputs)
5. [Measuring time and memory](#measuring-time-and-memory)
6. [Comparing two builds](#comparing-two-builds)
7. [Finding CPU hot spots](#finding-cpu-hot-spots)
8. [Looking at memory](#looking-at-memory)
9. [Reading the results](#reading-the-results)
10. [Recording the results](#recording-the-results)
11. [The benchmark runner](#the-benchmark-runner)
12. [Archive drivers](#archive-drivers)
13. [Node package script](#node-package-script)

## Rules for measurements

- Measure on a quiet host. Stop builds, fuzzing, other benchmarks and other
  heavy programs first. Nothing here controls thermal state or other load,
  so describe both with any result you publish.
- Compare results only from the same host, target and build settings.
- Change one thing at a time, and keep the input and the command the same
  for both builds.
- Run the two builds one after another, in alternating order, not in
  parallel.
- A run from a dirty working tree is information only. It is never a clean
  baseline.
- A faster scan that finds less is not a result. Check that both builds give
  the same findings. The benchmark runner checks the exact outcome of every
  workload, and a skipped input or a budget stop fails the run.
- Timing is never part of `just test`. Bazel tests check the outcome of every
  runner workload, not its speed.

## An analysis step by step

1. Write down the question, such as "is this change faster on large Git
   histories?", and pick an input that answers it. See [Inputs](#inputs).
2. Build the baseline from `main` and the candidate with the release
   settings. See [Builds](#builds) and [Comparing two
   builds](#comparing-two-builds).
3. Measure both builds on the same input: 1 warmup and 3 measured runs each,
   in alternating order. See [Measuring time and
   memory](#measuring-time-and-memory).
4. Check that both builds found the same findings.
5. To learn where the time or memory goes, build with
   `--config=profiling` and run a profiler. See [Finding CPU hot
   spots](#finding-cpu-hot-spots) and [Looking at
   memory](#looking-at-memory).
6. Read the stacks and the numbers before you decide. See [Reading the
   results](#reading-the-results).
7. Record the results. See [Recording the results](#recording-the-results).

## Builds

Measure a release build. These flags give the host the optimization and
link-time settings of the Linux and macOS release binaries. The Windows
release binaries use `release-opt` without `release-lto`:

```sh
bazelisk build --config=release-opt --config=release-lto //crates/rustleaks-cli:rustleaks
```

The `release-*` configurations in `.bazelrc`, such as
`release-macos-aarch64`, also select a target platform. Use them to measure
the exact settings of one release lane.

Profile a profiling build. `--config=profiling` uses the Linux and macOS
release settings and adds line tables and frame pointers, so a profiler can name
functions and source lines and walk the stack. On macOS the build also
writes a `.dSYM` folder next to the binary. Frame pointers can cost a
little time, so report numbers from a release build, not from a profiling
build.

```sh
bazelisk build --config=profiling //crates/rustleaks-cli:rustleaks //crates/rustleaks-eval:rustleaks_perf
```

The binaries to measure:

| Binary | Target | Built file |
| --- | --- | --- |
| The CLI | `//crates/rustleaks-cli:rustleaks` | `bazel-bin/crates/rustleaks-cli/rustleaks` |
| The benchmark runner | `//crates/rustleaks-eval:rustleaks_perf` | `bazel-bin/crates/rustleaks-eval/rustleaks_perf` |
| The Node addon, through the Node script | `//bindings/node:perf` | Run with `bazelisk run` |

The next build replaces the files in `bazel-bin`. Copy a binary to your own
folder before you build another commit or configuration.

## Inputs

Pick the input that matches the question:

- **A real folder or Git history**, scanned with the CLI. This measures
  everything a user waits for: reading files or running `git log`, scanning
  and writing the report. Use a checkout you have, or the public
  repositories that [Comparison workloads](comparison-workloads.md) fetches.
- **One benchmark runner workload.** The runner has 24 standard workloads and
  215 representative workloads. Each one isolates one part of the work,
  such as rule compiling, keyword search, decoding, dense findings, filters,
  directory reading, Git history shapes or CLI startup. Every workload checks
  its exact outcome. See [The benchmark runner](#the-benchmark-runner).
- **The archive drivers**, for archive expansion. See [Archive
  drivers](#archive-drivers).
- **The Node script**, for the Node package, its thread pool use and its
  event-loop delay. See [Node package script](#node-package-script).

Use a real input to find out whether a change matters to users. Use a
runner workload to repeat one operation many times, for a profile or for a
small change.

## Measuring time and memory

Keep outputs in a new private folder outside the checkout. `mktemp -d`
makes one that only you can read:

```sh
OUT=$(mktemp -d)
```

On macOS, `/usr/bin/time -l` prints the wall time (`real`), the CPU time
(`user` and `sys`), the peak resident set size in bytes, instructions
retired, cycles elapsed and the peak memory footprint:

```sh
/usr/bin/time -l bazel-bin/crates/rustleaks-cli/rustleaks dir crates --no-banner --redact --exit-code 0 --report-format json --report-path "$OUT/report.json"
```

On Linux, `/usr/bin/time -v` prints the times and the peak resident set size
in KiB, and `perf stat` counts instructions and cycles:

```sh
/usr/bin/time -v bazel-bin/crates/rustleaks-cli/rustleaks dir crates --no-banner --redact --exit-code 0 --report-format json --report-path "$OUT/report.json"
perf stat -e instructions,cycles,task-clock -- bazel-bin/crates/rustleaks-cli/rustleaks dir crates --no-banner --redact --exit-code 0 --report-format json --report-path "$OUT/report.json"
```

Instructions retired are the best signal for a small change, especially on
a host that is not fully quiet. Wall time and CPU time move with other load,
CPU frequency and the cores the scheduler picks. The instruction count of
the same work changes very little. It does not show cache misses, memory
stalls or how well work spreads across threads, so confirm a gain with
cycles and wall time on a quiet host.

Use the quick settings: 1 warmup run and 3 measured runs per build, and
report the median and each run. More runs help only when the runs disagree.

## Comparing two builds

Build the baseline from `main` and the candidate from your branch with the
same settings, and copy each binary out of `bazel-bin`:

```sh
OUT=$(mktemp -d)
git switch --detach main
bazelisk build --config=release-opt --config=release-lto //crates/rustleaks-cli:rustleaks
cp bazel-bin/crates/rustleaks-cli/rustleaks "$OUT/rustleaks-base"
git switch -
bazelisk build --config=release-opt --config=release-lto //crates/rustleaks-cli:rustleaks
cp bazel-bin/crates/rustleaks-cli/rustleaks "$OUT/rustleaks-candidate"
```

Then run them in alternating order on the same input. Run 0 is the warmup.
On Linux, use `/usr/bin/time -v`:

```sh
for run in 0 1 2 3; do
  for build in base candidate; do
    /usr/bin/time -l "$OUT/rustleaks-$build" git . --no-banner --redact --exit-code 0 --report-format json --report-path "$OUT/$build-$run.json" 2>> "$OUT/$build-time.txt"
  done
done
grep -E 'real|instructions retired|cycles elapsed|maximum resident' "$OUT/base-time.txt" "$OUT/candidate-time.txt"
```

Compare the medians of runs 1 to 3. Then check the findings. A JSON report
of the same scan is the same bytes every run, so the reports of the two
builds must match unless the change was meant to change findings:

```sh
cmp "$OUT/base-1.json" "$OUT/candidate-1.json"
```

The `leaks found` count in the timing files gives the number of findings of
each run.

For a comparison across many inputs, thread counts and other scanners, use
the [scanner comparison](comparison.md) harness. Before a release, compare
builds with it as [Releasing](releasing.md) describes.

## Finding CPU hot spots

Build with `--config=profiling`, then run a profiler on the CLI or on one
runner workload.

On macOS, record a short command from start to end with the Time Profiler
of Instruments:

```sh
xcrun xctrace record --template 'Time Profiler' --output "$OUT/cli.trace" --launch -- bazel-bin/crates/rustleaks-cli/rustleaks git . --no-banner --redact --exit-code 0 --report-path "$OUT/report.json"
```

Open the trace in Instruments with `open "$OUT/cli.trace"`, or export the
samples as XML:

```sh
xcrun xctrace export --input "$OUT/cli.trace" --xpath '/trace-toc/run[@number="1"]/data/table[@schema="time-profile"]' > "$OUT/time-profile.xml"
```

To profile one operation, repeat one runner workload with `--seconds` and
attach `sample`, which prints a call tree with sample counts and source
lines. Start the profiling build of the runner in the background, then
sample it while it runs:

```sh
bazel-bin/crates/rustleaks-eval/rustleaks_perf --representative --workload core-default-many-keywords-16-kib --seconds 30 > "$OUT/loop.jsonl" &
sleep 2
sample $! 20 -file "$OUT/sample.txt"
```

The CLI and Git workloads need the variables in [Executables and
archives](#executables-and-archives) when you start the runner this way.
Under `bazel run`, find the runner with `pgrep -n -x rustleaks_perf`
instead of `$!`.

On Linux, `perf` records with frame pointers and reports by symbol:

```sh
perf record --call-graph=fp -o "$OUT/perf.data" -- bazel-bin/crates/rustleaks-cli/rustleaks git . --no-banner --redact --exit-code 0 --report-path "$OUT/report.json"
perf report -i "$OUT/perf.data" --no-children --sort symbol
```

Use `perf record -p PID` to attach to a running runner loop. Some systems
allow `perf` for normal users only after an administrator lowers
`kernel.perf_event_paranoid`.

## Looking at memory

Peak memory comes from `/usr/bin/time` in [Measuring time and
memory](#measuring-time-and-memory). To see what a running process holds,
use these macOS tools on the PID of a CLI scan or a runner loop:

- `heap PID` lists live allocations by size and type.
- `vmmap -summary PID` lists memory regions and the physical footprint.
- Start the process with `MallocStackLogging=1` in its environment, then run
  `malloc_history PID -allBySize` while it runs. It prints the call stacks
  that allocated the live memory, largest first. Stack logging slows the
  process, so never time a run that uses it.

For example:

```sh
MallocStackLogging=1 bazel-bin/crates/rustleaks-eval/rustleaks_perf --representative --workload core-default-many-keywords-16-kib --seconds 15 > "$OUT/loop.jsonl" &
sleep 5
heap $! > "$OUT/heap.txt"
vmmap -summary $! > "$OUT/vmmap.txt"
malloc_history $! -allBySize > "$OUT/malloc.txt"
```

These are views of live memory at one moment, not a history of every
allocation. On Linux, use the peak resident set size from
`/usr/bin/time -v`.

## Reading the results

- Read the actual stacks before you blame a function. Link-time
  optimization inlines small functions into their callers, so time can show
  up in a caller.
- Check the outcome before the speed. The reports must match, and a runner
  workload fails when its outcome changes.
- A `--seconds` loop prepares the configuration, engine and input again for
  each run, so its profile includes setup. For a light workload each run
  has up to 1,000 steady iterations, so steady work usually outweighs
  setup. Compare with the phase rows of the workload, which time setup and
  steady scans apart.
- If the medians differ by less than the spread of the runs, the change is
  within noise. Repeat on a quieter host, or rely on instruction counts.
- A CPU time gain does not show a wall time gain, and the other way round.
  A gain at one thread count may be a loss at another.

## Recording the results

Write the results in the pull request. Record:

- the host: CPU model, core count, memory, OS version, and whether it was on
  battery or mains power;
- the commit and build configuration of each build;
- the exact command and input: the repository and its commit, or the
  workload ID;
- the settings: warmup and measured runs, `--jobs` and other flags;
- the median and every run of each number, with its unit; and
- that both builds gave the same findings.

Raw outputs stay in your private folder. Reports, runner output, traces,
samples and heap dumps can hold findings, file paths, user names and
environment details. Treat them like the other sensitive artifacts in
[Secret handling](threat-model.md#secret-handling) and [Security
checks](security-checks.md#private-local-fuzz-evidence). Never commit them,
and share only numbers that you have reviewed.

## The benchmark runner

`//crates/rustleaks-eval:rustleaks_perf` runs synthetic workloads with exact
expected outcomes. `bazel run` gives it the CLI and Git that some workloads
start. Its rows are JSON Lines on standard output. Run it with release
settings for numbers:

```sh
just perf-run
bazelisk run --config=release-opt --config=release-lto //crates/rustleaks-eval:rustleaks_perf -- --list
bazelisk run --config=release-opt --config=release-lto //crates/rustleaks-eval:rustleaks_perf -- --representative-list
```

### Standard workloads

`just perf-run` runs the 24 standard workloads once. To run one with a
warmup and a fixed number of iterations:

```sh
bazelisk run --config=release-opt --config=release-lto //crates/rustleaks-eval:rustleaks_perf -- --workload default-one-keyword --warmup 1 --iterations 10
```

- Iterations are 1 to 10 and warmup is 0 to 10. A warmup run prepares a new
  engine, so it warms process setup and caches, not a kept engine. A
  workload may reuse its engine across measured iterations.
- The rows use the timing scope `standard-v1-includes-verification`. The
  timers include finding or output fingerprinting and, in some cases,
  dropping the outcome. Fixture preparation is outside the timers.
- Report workloads count findings, and scan workloads count input bytes. Do
  not combine the two into one bytes per second series.
- The `default-*` workloads use every built-in rule, as a scan does by
  default. `gitleaks-compile` compiles only the Gitleaks-based rules in
  `gitleaks.toml`. The `bm-*` workloads are the Gitleaks allowlist
  benchmarks. [Built-in rules](../user/built-in-rules.md) gives the rule
  counts.

### Representative workloads

The representative workloads time each operation apart. The runner runs one
workload per call:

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
  Input, configuration and outcome fingerprints and exact work counts go
  with every row.

`--seconds N` (1 to 600) runs the workload again and again for about N
seconds, so a profiler can sample it. A short run first measures one
steady iteration with the workload's own timers, and each run then has as
many iterations as fit in a tenth of N, from 1 to 1,000. `--iterations`
sets the number instead. The loop finishes the run in progress, so a heavy
workload, or a large `--iterations`, can run past N. Every run must give the same outcome as the
first. It prints one row with the number of runs, in the scope
`representative-v1-repeated-runs-include-setup`.

The workloads come in these families. Every module is in
`crates/rustleaks-eval/src/perf/` and lists how its expected outcomes are
built:

| Family | Example ID | Module | What it covers |
| --- | --- | --- | --- |
| Core | `core-mixed-16-kib` | `representative.rs` | Mixed, dense, minified, invalid UTF-8, multiline and many-rule inputs, `core-default-*` with every built-in rule, decode depth 0 and 5, session merge, JSON and SARIF output |
| Edges | `core-edge-marker-16-kib` | `edge_workloads.rs` | Long lines, many candidates, stopwords, invalid UTF-8, empty matches and percent decoding |
| Gates | `core-gate-nine-misses-4-mib` | `gate_controls.rs` | Inputs where a literal check can or cannot skip rule searches |
| Normalization | `core-normalization-ascii-256-kib` | `normalization_workloads.rs` | Normalization of ASCII and invalid UTF-8 input |
| Gitleaks rules | `core-prose-keywords-16-kib` | `default_rule_workloads.rs` | The rules in `gitleaks.toml` on keyword, near-miss, Unicode, minified, realistic and contention inputs |
| Fragments | `core-fragments-json-16-kib` | `fragment_workloads.rs` | JSON, log and invalid UTF-8 records in fragments from 16 KiB to 12 MiB |
| Built-in rules | `builtin-rules-workers-4` | `builtin_rule_workloads.rs` | Every built-in rule, loaded as the CLI loads it: startup, keyword admission, a 1 MiB mixed input, and 1, 4 or 8 threads on one shared engine |
| Workers | `core-workers-gitleaks-shared-4` | `worker_workloads.rs` | 12 MiB in 768 fragments on 1, 4 or 8 threads, with a shared engine or one clone per worker |
| Decoding | `core-decode-many-base64-depth-1` | `decode_workloads.rs` | The decoder on many, long, look-alike and absent encoded values |
| Reports and sessions | `serialize-csv-10000` | `report_workloads.rs` | Baseline classification, report output and configuration compiling |
| Sources and CLI | `source-many-small-w4` | `representative_io.rs` | Directory reading, Git blobs, CLI startup, `dir`, `git` and standard input, and every archive format |
| Source scale | `source-blank-lines-12-mib` | `source_scale_workloads.rs` | Traversal, chunking, Git history shape, archive limits and CLI behavior at scale |
| CLI matrix | `cli-matrix-dir-report` | `cli_matrix_workloads.rs` | Fresh CLI processes in `dir` and `git` modes on one generated repository |
| Dense | `dense-github-lines` | `dense_workloads.rs` | Dense findings from 25,000 to 400,000 bytes, long lines and many findings |
| Git shapes | `git-many-branches` | `git_shape_workloads.rs` | One huge hunk, many files, many branches, merges and renames |
| Filters | `filters-allowlist-build` | `filter_workloads.rs` | Allowlist, stopword, capture group, composite rule and finding construction costs |

Expected findings, work counts, decoded bytes and limit issues come from the
fixture generators and the documented limits, never from scanner output.
Unit tests run every family at a smaller size and check the exact outcome.
Planted values are synthetic. Before a run, a check fails if the filler text
holds any keyword of the selected configuration, so only plants can produce
findings.

Notes for some workloads:

- The Gitleaks rules, workers and fragments families use `gitleaks.toml`
  alone, because their work counts model its one rule without keywords. The
  built-in rules have 27 rules without keywords.
- Run `core-decode-long-line-many-findings` only on a host with at least
  12 GiB of free memory.
- The source scale fragment boundaries follow a model of `FileSource`: a
  100,000-byte read, then read-ahead through a 4,096-byte buffer until a
  blank line or 25,000 extra bytes. A file without line breaks gives one
  125,000-byte fragment and then 28,672-byte fragments.
- The fragments family ends each fragment with one reviewed private-key
  sample. Every fragment must finish with one finding, no decoded bytes and
  no termination.
- The CLI matrix starts a fresh CLI process for each iteration. Phases
  without a profile pass `--jobs 1`, so their timings do not depend on the
  number of CPUs. Its size series writes 128 MiB to the system temporary
  folder.
- The dense shapes run at sizes from 25,000 to 400,000 bytes, smallest first
  in each iteration. The time ratio between neighboring sizes is near 2 for
  linear growth. `dense-generic-specific-one-line` repeats one value on one
  line for a generic rule and a specific rule with the same regex, so its
  scans include the filter that removes one generic finding for each
  occurrence. `memory-many-findings-scan` and `memory-many-findings-json`
  differ only by the JSON report, so their peak RSS shows the memory that
  the JSON writer adds.
- The Git shapes report the Git reader alone and the reader with detection.
  The reader runs `git log`, so its phase covers the history walk and patch
  parsing together.

### Executables and archives

`bazel run` finds the CLI and Git through the runfiles beside the runner.
To start the built runner directly, set `RUSTLEAKS_PERF_CLI` and
`RUSTLEAKS_PERF_GIT` to absolute paths of a `rustleaks` and a `git`
executable.

The archive workloads, `archives-all-formats` and the `archive-*` and
`git-archive-blobs` workloads, run the archive driver test binary, because
`rustleaks-eval` does not turn on the `archives` feature. Build the driver
and name it in `RUSTLEAKS_PERF_ARCHIVE_DRIVER`:

```sh
bazelisk build --config=release-opt --config=release-lto //crates/rustleaks-sources:perf_archives_test
export RUSTLEAKS_PERF_ARCHIVE_DRIVER="$PWD/bazel-bin/crates/rustleaks-sources/perf_archives_test"
bazelisk run --config=release-opt --config=release-lto //crates/rustleaks-eval:rustleaks_perf -- --representative --workload archives-all-formats --iterations 3
```

The driver reads its fixtures from the checkout in `RUSTLEAKS_PERF_ROOT`.
Under `bazel run`, the runner sets it to the checkout. Zstandard and bzip2
fixtures are hand-built zero runs, since no encoder is available without a
new dependency.

## Archive drivers

`crates/rustleaks-sources/tests/perf_archives.rs` holds two ignored tests
that time archive expansion without detection. Normal test runs check only
their verifier and small-scale outcomes. Run them directly:

```sh
RUSTLEAKS_PERF_ITERATIONS=3 bazelisk run --config=release-opt //crates/rustleaks-sources:perf_archives_test -- --exact representative_archive_driver --ignored --nocapture
RUSTLEAKS_PERF_ITERATIONS=1 RUSTLEAKS_PERF_ARCHIVE_SCALE_WORKLOAD=archive-tar-10000-members bazelisk run --config=release-opt //crates/rustleaks-sources:perf_archives_test -- --exact representative_archive_scale_driver --ignored --nocapture
```

- `representative_archive_driver` expands one fixture of each archive
  format. `RUSTLEAKS_PERF_ITERATIONS` is 1 to 1,000.
- `representative_archive_scale_driver` runs one of the archive scale
  workloads that `RUSTLEAKS_PERF_ARCHIVE_SCALE_WORKLOAD` names, such as
  `archive-high-ratio-gzip` or `archive-nested-depth-8`, with the default
  archive limits. The high-ratio workloads expand up to those limits and can
  take minutes. `RUSTLEAKS_PERF_ITERATIONS` is 1 to 1,000.
- Each phase is one line that starts with `RUSTLEAKS_PERF_ARCHIVE_PHASE=`
  and holds a JSON object.

## Node package script

`bindings/node/perf.cjs` measures the Node package with its default
options. Bazel runs it as `//bindings/node:perf`, with the package and the
addon that Bazel built. Build it with a release configuration, because the
default build of the addon is not optimized:

```sh
bazelisk run --config=release-bindings-macos-aarch64 //bindings/node:perf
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

`//bindings/node:perf_test` runs every case once on a small input, with
`RUSTLEAKS_PERF_SMOKE=1`, so the script keeps working. It checks no time.
The script's numbers describe the host that ran it.
