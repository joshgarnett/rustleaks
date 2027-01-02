# Dependencies

This page is for maintainers. It states the dependency policy, the unsafe
code boundary of the dependency graph, and the decisions about archive
codecs. Adding a dependency, or a semver-incompatible update of one, needs
maintainer approval. A semver-compatible update of an existing crate or pin
needs only normal review, and a crate update must also pass `cargo vet`. A
change of the Rust toolchain, `rules_rust` or the Bazel minor version
always needs approval.
[Pinned tools and downloads](#pinned-tools-and-downloads) has the details
and the other changes that need approval. The checks that enforce this
policy are in [Security checks](security-checks.md).

## Policy

- Prefer small, maintained crates with compatible permissive licenses and a
  good security record. Record lasting choices on this page. Commit
  `Cargo.lock`.
- `just deps-repin` is the only command that regenerates the Cargo,
  crate-universe and Bazel module lockfiles. It keeps existing resolutions
  unless changed requirements need updates. Review every lockfile diff,
  including the separate fuzz workspaces.
- The crate graph, and what `rustleaks-core` may depend on and expose, are
  in the [design rules](architecture.md#design-rules) and
  [crates](architecture.md#crates) of the architecture.
- Owned crates forbid unsafe code, except `rustleaks-ffi`, the C ABI of the
  bindings. See [Unsafe code in
  rustleaks-ffi](#unsafe-code-in-rustleaks-ffi). A dependency with necessary
  unsafe code needs isolation, a written reason, license review and
  adversarial tests.
- License and advisory checks must pass before a release. `just security`
  rejects any entry in `supply-chain-exceptions.toml`. Accepting an
  exception needs maintainer approval and a change to that check, and the
  exception must be time-limited and backed by evidence. Never remove the
  check to hide an advisory.
- Published crates use semver ranges that work with the MSRV, Rust 1.97
  (`rust-version` in the root `Cargo.toml`). Development uses the pinned
  toolchain in `rust-toolchain.toml`. CI also
  builds with the MSRV and runs the native platform lanes.
- Any change to a dependency version, feature, target or publication boundary
  reopens the review on this page.

The Go package in `bindings/go/` uses only the Go standard library. No Go
program, Gitleaks or other executable oracle is in the dependency graph.

GitHub workflows use only external actions pinned to a full commit SHA,
with the release tag in a comment. Adding an action, or a
semver-incompatible update of one, needs maintainer approval, like any other
dependency. A semver-compatible update needs normal review. The release
workflows use
`actions/attest-build-provenance` for build provenance and `actions/attest`
for the PyPI publish attestations of the wheels (PEP 740), in
`publish-python.yml`. `actions/attest` is the
action that `actions/attest-build-provenance` wraps. `release/python/upload.py`
turns its Sigstore bundles into PyPI's attestation format with the Python
standard library, without `pypi-attestations` or `sigstore`.

## Pinned tools and downloads

Apart from crates and actions, the build downloads tools and files that are
pinned by version and by hash, commit or digest. `cargo xtask pins list`
prints each one with its family, version, source hosts and the file that
holds the pin. It reads only repository files.

| Family | Pinned in | Update signal |
| --- | --- | --- |
| Bazel modules, Rust toolchain | `MODULE.bazel`, `rust-toolchain.toml` | `pins check`, and Dependabot for the Rust toolchain. Dependabot's Bazel updater cannot evaluate the crate-universe extension, so it has no Bazel entry. Rust 1.97.1 also sets the MSRV, Rust 1.97, so it stays on purpose |
| Bazel, Bazelisk, Cargo tools | `.bazelversion`, the setup action, workflows | `pins check` |
| actionlint, ShellCheck | `crates/xtask/src/actionlint.rs`, which `just actionlint` downloads | `pins check` |
| Node 24 and 26, with their Node-API headers | `MODULE.bazel` | `pins check`, which fails on a newer security release of a pinned line |
| Go SDK | `MODULE.bazel` | `pins check`, which fails on a newer patch of the pinned line or when the line is no longer supported |
| CPython 3.12 to 3.15 | `rules_python`, and the aarch64 musl override in `MODULE.bazel` | Follows `rules_python`. Change the override in the same pull request; `build-system-check` fails when its version, release or SHA-256 differs from the runtime manifest of the pinned `rules_python` |
| TypeScript, `@types/node`, `undici-types` | `MODULE.bazel` | `pins check`. `undici-types` stays in the range that the pinned `@types/node` accepts |
| Alpine 3.21 `libgcc`, `libstdc++`, `libatomic` | `MODULE.bazel` | URLs only |
| Nightly Rust, container images, Scoop installer, corresponding source inputs | The setup action, workflows, `corresponding_source.rs` | URLs only. They are fixed on purpose |
| apt packages `musl`, `musl-tools`; runner images, with the `rpm` package that holds `rpmbuild` | Workflows | Not pinned. They move with the runner image, like the MSVC toolset |

`cargo xtask pins check` first checks, without network, that the copies of
each pinned version listed in [Refreshing pins](#refreshing-pins) agree.
The unit test `repository_pin_copies_agree` of
`//crates/xtask:xtask_unit_test` runs the same check on every pull request.
Then the command sends a HEAD request to every pinned URL and reads the
public release index of each family. It fails when a URL no longer
resolves, when nodejs.org marks a newer release of a pinned Node line as a
security release, or when the pinned Go line has a newer patch or is no
longer supported. It also fails when an index lists no release of a pinned
input. Go patch releases carry security fixes as a rule. Other
newer releases are listed and do not fail the check. The command changes no
file. The weekly workflow runs it in the "Pinned inputs" job, with read-only
permissions, writes the table to the job summary, and keeps the pins with a
newer release in a report (`--stale-report FILE`). The "Stale pins issue"
job then opens or updates one `dependencies` issue named "Stale pinned
inputs" that lists them, and closes it when no pin is stale. That job is the
only one with `issues: write`, and it runs only the GitHub CLI. When the
"Pinned inputs" job fails, fix the cause or open a `dependencies` issue.

`cargo xtask build-system-check` requires every `http_archive`, `http_file`
and interpreter override in `MODULE.bazel` to download from a host that a
family in `crates/xtask/src/pins.rs` covers. A new download source therefore
also needs a change to the inventory.

`pins check` does not read the downloads that a Bazel module makes itself.
The `llvm` module 0.8.28 pins these by hash in its own files, and the
Rustleaks build fetches them:

| Download | Hosts | Used by |
| --- | --- | --- |
| Prebuilt LLVM 23.1.8 toolchains, Clang resource folder, `llvm-project` source | `github.com/hermeticbuild` | Every build |
| glibc 2.28 source | `github.com/bminor/glibc` | GNU Linux targets. The module extracts only the files that the glibc build uses, with `http_bsdtar_archive` |
| `bsdtar` of `tar.bzl` | `github.com/hermeticbuild/bsdtar-prebuilt` | `http_bsdtar_archive`, for the glibc source and the macOS SDK |
| glibc 2.28 headers | `github.com/cerisier/glibc-headers` | GNU Linux targets |
| Linux kernel headers | `github.com/cerisier/kernel-headers` | GNU and musl Linux targets |
| macOS SDK | `swcdn.apple.com`, then `web.archive.org` | macOS targets |
| musl 1.2.6 source | `musl.libc.org`, then `mirror.bazel.build` and `deb.debian.org` | The shared musl `libc.so` that the musl binding shared libraries link against as an import, `DT_NEEDED libc.so`. It is not shipped. The module applies three musl CVE patches |
| `with_cfg.bzl` 1.2.0 | `github.com/fmeum/with_cfg.bzl` | The module's runtime build rules |

The maintainer approved the musl fallback hosts `mirror.bazel.build` and
`deb.debian.org` on 2027-01-02. A module update that adds a host to this
table needs the same approval as any new download host. CI keeps no
repository cache, so every CI run fetches these again, including the weekly
run of the CI workflow, and a dead URL there fails CI.

Updates come in two tiers, as [Approval
boundaries](../../AGENTS.md#approval-boundaries) says:

- A semver-compatible update of an existing pin, Bazel module, action or
  crate needs only a normal reviewed pull request. Semver-compatible means
  the same major version, and for a 0.x version the same minor version:
  0.10.2 to 0.10.3 qualifies, 0.19 to 0.22 does not. The hashes must come
  from the upstream checksum source, and a crate update qualifies only when
  `cargo vet` passes. This tier includes a new Alpine hash for the current
  revision of the same package and branch, which Alpine publishes when it
  rebuilds a package and removes the old one. Alpine 3.21 has reached end
  of life, so it is not expected to rebuild these packages.
- Maintainer approval comes first for a new dependency, pin, download, line
  or download host, for a semver-incompatible update, and for any change of
  the Rust toolchain, `rules_rust` or the Bazel minor version.

Update the security check tools, `cargo-audit`, `cargo-deny`, `cargo-vet`
and `cargo-geiger`, within a week of a new release, because an old version
can stop reading newer advisory data. Ask for approval at once when the
update is semver-incompatible. The weekly check only reports; each update
is a reviewed pull request. [Refreshing pins](#refreshing-pins) has the
procedure.

The Alpine libraries are test-only runtime libraries for the musl Node
tests. They are not shipped. The musl lanes run them on the musl loader of
the runner image, from the Ubuntu `musl` package.

## Download retries

A short failure of a download server should not fail a CI job. Each layer
retries a bounded number of times, and a retry never changes what is
accepted: every SHA-256, npm integrity and attestation check runs on the
result.

- Bazel downloads the external repositories. `.bazelrc` sets five
  downloader retries and eight connection attempts, the Bazel defaults,
  and three times the default read timeout. Bazel does not retry every
  error, so a read timeout can still fail a fetch.
- So each main Bazel lane runs the local action `.github/actions/fetch`
  before its build and test steps. It loads and analyzes the lane's
  targets with `bazelisk build --nobuild`, and when that fails, runs it
  again after 15, 30 and 60 seconds with `bazel/ci/retry.sh`. The later
  steps find the repositories in the repository cache. The Windows lanes
  of the release dry run do not use it, because their two builds must
  start from new output roots.
- A curl download that is safe to repeat uses `--retry 5
  --retry-all-errors --retry-max-time 300 --connect-timeout 30`. Without
  `--retry-delay`, curl waits 1 second and doubles the wait each time. A
  registry poll that waits for a new version retries in its own loop, a
  check with a deadline writes out the HTTP status, and the PyPI token
  exchange is a POST, which never repeats. `Invoke-WebRequest` uses
  `-MaximumRetryCount 5`. The workflow policy requires these forms.
- Cargo and rustup retry their downloads five times: each workflow that
  sets up Rust sets `CARGO_NET_RETRY` and `RUSTUP_MAX_RETRIES`.
- The Alpine packages have a second URL on `mirrors.edge.kernel.org`.
  Bazel tries the URLs in order.
- `cargo xtask pins check` retries each request three times.

`//bazel/ci:retry_test` runs the retry script with a fake `sleep`, and runs
curl with the retry form against a local server that fails the first
request. To change a setting, edit the Bazel options in `.bazelrc`, the
waits in `bazel/ci/retry.sh`, the curl form in `CURL_RETRY` of
`crates/xtask/src/workflows.rs` and in `bazel/ci/retry_test.py`, or the
counts in the `env` of each workflow.

## Refreshing pins

1. Run `cargo xtask pins check`. It prints the status of every pin, lists
   dead URLs, and fails on the problems described above. It changes no
   file.
2. If a change needs approval (see [Pinned tools and
   downloads](#pinned-tools-and-downloads)), ask the maintainer to approve
   every such change at once, in one list. A semver-compatible update of an
   existing pin needs none.
3. Change the pins in one pull request. Take each hash from the upstream
   checksum source:

   | Family | Hash source |
   | --- | --- |
   | Node and its Node-API headers | `SHASUMS256.txt` of the Node release, on nodejs.org or, for the ARM64 musl build, unofficial-builds.nodejs.org |
   | Go SDK | The go.dev JSON index, `https://go.dev/dl/?mode=json` |
   | npm packages | The `dist.integrity` field of the version in the npm registry |
   | CPython | The `SHA256SUMS` file of the python-build-standalone release |
   | Bazelisk | The `.sha256` file of each asset of the Bazelisk release |
   | actionlint | The `actionlint_<version>_checksums.txt` file of the release |
   | ShellCheck | ShellCheck publishes no checksum file, so take the SHA-256 digest that GitHub lists for each release asset, and check it against a download over HTTPS |
   | Alpine packages | Alpine publishes no file hash, so hash the `.apk` file downloaded over HTTPS from `dl-cdn.alpinelinux.org`, and check that `mirrors.edge.kernel.org` serves the same bytes |

4. Change every copy of the version in the same pull request. Some pins
   are copied outside the file that `pins list` names. `pins check` and the
   unit test `repository_pin_copies_agree` compare the Node, Bazelisk,
   nightly, cargo-fuzz, cargo-public-api, security tool, Just, Rust and
   `llvm` copies outside Rust code:

   | Pin | Copies |
   | --- | --- |
   | Rust nightly | The `nightly-toolchain` default in `.github/actions/setup/action.yml`, `FUZZ_TOOLCHAIN` in `crates/xtask/src/fuzzing.rs` (the Miri and public API commands use it too), `testdata/public-api/README.md` and the tool list in [Security checks](security-checks.md) |
   | Bazelisk | The version and asset hashes in `.github/actions/setup/action.yml` |
   | cargo-fuzz | `.github/actions/setup/action.yml`, `CARGO_FUZZ_VERSION` in `crates/xtask/src/fuzzing.rs` and [Security checks](security-checks.md) |
   | cargo-audit, cargo-deny, cargo-vet, cargo-geiger | `.github/actions/setup/action.yml`, the `CARGO_*_VERSION` constants in `crates/xtask/src/security.rs` and [Security checks](security-checks.md) |
   | cargo-public-api | `.github/workflows/release-dry-run.yml`, `crates/xtask/src/qualify.rs` and `testdata/public-api/README.md` |
   | Rust toolchain | `rust-toolchain.toml`, `RUST_VERSION` in `MODULE.bazel`, `rust-version` in the root `Cargo.toml` (the MSRV), and `build_system.rs`, `package.rs`, `qualify.rs`, `release_artifact.rs` and `release_artifact/notices/library.rs` in `crates/xtask/src/` |
   | `rules_rust` | `MODULE.bazel` and `crates/xtask/src/package.rs` |
   | `llvm` Bazel module | `MODULE.bazel`, `crates/xtask/src/release_artifact/corresponding_source.rs` and `release/corresponding-source/README.md` |
   | TypeScript | `MODULE.bazel`, the `_TYPESCRIPT` table in `bazel/node/defs.bzl`, the type check versions in `bindings/node/BUILD.bazel` and `bazel/node/testdata/BUILD.bazel`, and `consumer_tools` in `release/node/BUILD.bazel` |
   | CPython | The aarch64 musl override in `MODULE.bazel`, which changes with `rules_python` |

5. Run `just deps-repin` when a Bazel module changed. Run
   `cargo xtask release-artifact notices` when a crate changed. A Rust
   toolchain or `llvm` module update also needs a review of the runtime
   notices in `release/notice-inputs/runtime/catalog.json`, because
   `notices --check` fails until their versions match the new pins.
6. Run `cargo xtask pins check`, `just ci` and `just security`. A Node or
   Alpine change also needs the musl CI lanes, which run every Node test
   with the pinned Alpine libraries.
7. In the pull request body, write for each changed pin:
   - the old and new version;
   - a link to the upstream release notes;
   - where each hash came from;
   - what in the release notes matters here, such as breaking changes,
     security fixes and configuration format changes, and what the pull
     request changed for them; and
   - that `cargo xtask pins check` now shows the pin as current.

## Core dependencies

### Regex

`rustleaks-core` requires `regex-syntax ^0.8.5` and
`regex-automata ^0.4.12`, so that applications can share these maintained
release lines. These versions use Unicode 16 tables. So Unicode properties and
case folding can differ from the Go behavior recorded in the test corpora
for code points assigned
or changed after Unicode 15. The private frontend still accepts only Go
property names. The generated Go lowercase tables used outside regular
expressions stay on Unicode 15. A regex dependency update needs the full
regex regression corpus and a security review.

The core and core fuzz manifests turn on the `regex-automata` features
`meta`, `hybrid`, `dfa-onepass`, `nfa-backtrack` and `perf`, with the syntax,
Unicode and PikeVM features. The private meta engine uses pooled search
caches, literal acceleration, the lazy DFA and bounded capture engines. It
keeps leftmost-first matching and the Go frontend. There is no `regex`,
`grep-regex` or `grep-searcher` dependency.

`dfa-build` stays off, and the meta configuration turns off full DFA
construction so that feature unification downstream cannot turn it on. The
lazy DFA cache is 2 MiB per direction and the one-pass DFA limit is 1 MiB.
These are not a heap limit for the whole engine. The
[backend review](../dependency-audits/regex-meta-backend.md) records the
source paths, the minimum-version API check and the fallback policy.

### JSON

`serde_json` is a runtime dependency of the core because the Gitleaks
baseline file is a JSON report. The session parser wraps its tokenizer with
a private visitor that matches Go field handling, null and duplicate fields,
invalid UTF-8 and lone surrogate replacement. No JSON type appears in the
public session API.

### Byte search

`rustleaks-core` and `rustleaks-sources` require `memchr ^2.7` to find
bytes and substrings, such as line ends, Git patch lines, allow comments
and redacted secrets. `aho-corasick` and `regex-automata` already depend on
it, so the locked graph gains no package. Its unsafe code is the
architecture-specific search described under [Core](#core).

## Unsafe code in dependencies

All owned crate roots except the root of `rustleaks-ffi` use
`#![forbid(unsafe_code)]`, and the security check rejects unsafe code in any
other owned crate. Some registry dependencies contain unsafe code inside.

Dependency review uses the locked Cargo and Bazel resolutions, cargo-deny,
cargo-vet, RustSec and the unsafe inventory. Written audits of exact package
versions are in [`docs/dependency-audits/`](../dependency-audits/README.md),
and the cargo-vet records in `supply-chain/audits.toml` point to them. It does not hash complete
dependency trees, because those hashes change on every routine update without
showing whether a security boundary changed.

The dependency check looks at the all-target normal graph of
`rustleaks-core` and the all-feature graph of `rustleaks-sources`. It rejects
higher-layer or codec dependencies in the core, common native build helpers,
native `-sys` crates, and any package that declares Cargo's `links` key.
This check reads the dependency graph. It is not compile evidence; the
target compile checks are separate.

The cargo-geiger check requires used unsafe code, on every checked host, in
exactly the common packages listed in `reviewed_unsafe_packages` in
`crates/xtask/src/security.rs`.

Some targets also show used unsafe code in `cpufeatures@0.3.1` and
`libc@0.2.192`. These are the only two reviewed additions. The check fails
when a common package disappears, an unreviewed package appears, or a
first-party crate reports unsafe code. This inventory detects change. It is
not an audit or a reachability claim.

### Core

The unsafe boundary of the published core is narrow:

- `aho-corasick`, `regex-automata` and `memchr` provide checked search APIs
  over borrowed byte slices, and keep architecture-specific acceleration
  inside;
- `serde`, `serde_json`, `toml`, `winnow` and their helpers provide safe
  parsing and serialization APIs; and
- proc-macro crates run at build time and are not linked into the library.

The regex features above reach the lazy DFA transition indexing and the
thread-aware cache pool of `regex-automata 0.4.19`. The
[backend review](../dependency-audits/regex-meta-backend.md) covers them for
0.4.18, and the
[2026-11-23 delta review](../dependency-audits/maintenance-2026-11-23.md)
covers the changes in 0.4.19, including the pool's fixed default of 8
shards.
Owned code uses pooled safe search APIs and never mixes caches between
expressions. The pool keeps scratch space across scans; concurrent searches
and cloned engines can keep more caches.

### Archives

The `archives` feature of `rustleaks-sources` is the only production
boundary for archive codecs. No codec type crosses the source API, no codec
enters `rustleaks-core`, and the default features resolve no codec. The codec
graph is pinned exactly.

- `lzma-rust2 0.27.0` has optimization turned off. `lz4_flex` uses its
  checked, safe encode and decode features.
- The bzip2, RAR and 7z forks in this repository forbid unsafe code.
- RAR2 uses `compcol 0.8.3` with only `alloc` and `rar2`. That graph has no
  normal dependencies, build script, native code or unsafe Rust. It
  streams decoded output from the fixed 1 MiB window instead of building
  the whole member in memory. A synthetic archive regression keeps
  expected bytes that were checked against the Go decoder. The
  [compcol 0.7.8 review](../dependency-audits/compcol-0.7.8.md) records the
  repeated-match correction and a notice issue in unselected bzip2 code,
  which Rustleaks neither compiles nor redistributes. The
  [0.8.0 delta review](../dependency-audits/maintenance-2026-11-20.md#compcol)
  records the streaming change and why the exemption remains, and the
  [0.8.1 review](../dependency-audits/maintenance-2026-12-07.md#compcol)
  records that the selected files did not change, and the
  [0.8.3 review](../dependency-audits/maintenance-2027-01-02.md#compcol)
  that only their documentation comments changed. Turning on other codecs
  or distributing their sources reopens the review.
- XZ checksums use pinned `sha2`. Its portable and hardware dispatch is the
  main intended unsafe boundary for archives.
- The Bazel workspace feature union turns on the SIMD checksum path in
  `miniz_oxide` through `flate2`, using the audited `simd-adler32 0.3.10`.
  The Cargo graph for sources alone keeps a narrower feature set.
- The owned 7z parser checks unique stream bindings, packed input references
  and acyclic coder graphs before it builds any decoder. This is safe Rust
  with linear work bounded by the header.

Archive input is also limited by depth, entry, member, total and spool
limits, and is covered by hostile-input tests and fuzzing.

### Platform crates

`rustix`, `libc`, `linux-raw-sys` and `windows-sys` appear only through
target-specific development checks that watch process cleanup. They are not
normal dependencies of the published core. Audit the platform graph again if
one becomes a normal dependency.

### Tokenizer data

The Vercel predicate uses immutable cl100k data under the OpenAI and
tiktoken-rs MIT notices next to it. This adds no Cargo dependency and no
runtime loader. The generator checks the original asset hash and size, both
licenses, the full source vocabulary and every derived table byte. See the
[tokenizer data README](../../crates/rustleaks-core/data/README.md).

### Limits of this review

A plain text search also finds the word `unsafe` in several selected crates.
This counts comments, tests, build code, unused features and other target
branches, so it overstates active code. The safety argument is the exact
feature graph, the safe API boundary, the resource limits, the focused tests
and fuzzing, and the version and source policy together. It is not a claim
that all dependencies are safe Rust.

`cargo deny check` must pass advisories, bans, licenses and sources. CI runs
the platform tests natively on all eight targets (see
[Testing](testing.md#platforms)). The tests reach
dependency code only with the inputs they pass to it. Compiling for a target
does not test its architecture-specific unsafe paths.

## Unsafe code in rustleaks-ffi

`crates/rustleaks-ffi` is the C ABI that the Go and Python bindings call.
With its `node` feature, the same crate is the Node-API addon of the Node
package. A C ABI must read caller memory through raw pointers, and an addon
must call Node-API functions and be called back by Node, so this crate is
the one owned crate that allows unsafe Rust. Detection stays in safe
`rustleaks-core` code. Allowing unsafe Rust in any other crate, or adding a
dependency for the addon, such as napi-rs, needs maintainer approval.

Rules for the crate:

- It cannot inherit the workspace lints, because a `forbid` cannot be
  relaxed. Its own lint table and its crate root deny
  `unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks` and
  `clippy::missing_safety_doc`. Every unsafe block has a `SAFETY:` comment,
  and every exported function documents its pointer rules. Every unsafe
  `Send` or `Sync` implementation explains why its pointer views or handles
  can be shared between threads.
- C ABI exports are `unsafe extern "C"` functions marked with edition 2024
  `#[unsafe(no_mangle)]`. Every body runs inside
  `catch_unwind`, which keeps a panic from aborting the host process, and the
  crate does not compile without `panic = "unwind"`.
- Outside the `node` module, unsafe code only checks and reads caller
  pointers, writes out parameters, turns handles into boxes and back, and
  marks the lists of views that a handle owns as safe to share between
  threads. It frees only handles that the library made. `src/harness.rs` is a safe
  Rust client of the ABI for the tests and the fuzz target; it marks its
  engine and cancel handle wrappers as safe to share between threads, as the
  ABI allows.
- The `node` module, the addon, uses unsafe code for these things only.
  It calls the Node-API functions on the thread that Node called it on,
  and copies bytes out of a typed array and into a new `ArrayBuffer`. It
  turns job and handle pointers into boxes and back in the callbacks that
  Node invokes: the native functions, the work and completion callbacks
  and the finalizers. It pins its own image on macOS and Windows, and on
  Windows it looks up the Node-API functions in the host process. The work
  callback on a pool thread calls no Node function, and the part of a job
  that it gets holds no Node handle and is `Send`. `src/node/pack.rs`,
  `src/node/options.rs` and the fuzz harness in `src/node/harness.rs` are
  safe Rust and build without the feature.
- Only `src/node/sys.rs` declares foreign functions: the Node-API
  functions, written by hand from `node_api.h` and `js_native_api.h`, and
  the few system functions of the image pin and the Windows lookup. A
  Bazel test compares the Node-API declarations with the headers of each
  pinned Node line.
- It has `publish = false` and adds no dependency: no `libc`, no cbindgen
  and no napi-rs. `include/rustleaks.h` is written by hand, and a unit test checks
  its function names, parameter types, constants and struct layouts against
  the Rust code.
- Its fuzz target and test roots forbid unsafe code, with one exception:
  `tests/linktest/other.rs`, the second static library of the cgo link
  test. It denies the same unsafe lints as the crate, and its only unsafe
  Rust is `#[unsafe(no_mangle)]` under a `SAFETY:` comment. `just security`
  checks both rules, and also rejects unsafe Rust in every test root of the
  other crates and in the Rust files under `bazel/`, `bindings/` and
  `release/`. This search reads source text. It catches the `unsafe`
  keyword, unsafe attributes, assembly macros and includes of non-Rust files
  as written, but not a macro renamed with `use ... as` or passed through
  another macro. It also does not follow an include. It accepts a literal
  `.rs` target of `include!` or `#[path]` as written. So it does not read a
  target in `crates/rustleaks-ffi`, a target outside `crates/`, `bazel/`,
  `bindings/` and `release/`, or a file named only `.rs`. The compiler's
  `forbid(unsafe_code)` lint and review are the controls; the search
  catches unsafe code added by mistake.

The Go `unsafe`, cgo and `syscall` code, the Python ctypes code and the
TypeScript code of the Node package under `bindings/` are part of the same
reviewed boundary. The TypeScript code checks every option and passes the
addon only numbers, strings, typed arrays and handles, so no user getter
or Proxy runs while native code holds a pointer. Review them with the
crate when the ABI or the addon changes.

The checks: `just security` requires every other owned crate root to forbid
unsafe code, and checks the lints of this crate's root and manifest. It
fails when a Rust file other than `src/node/sys.rs` has a foreign block,
and runs selected tests of the crate under Miri, the Node result packer
tests among them. The search for foreign blocks reads source text. Every
`extern` in code counts as one, except `extern crate` and the ABI of a
function definition, such as `pub unsafe extern "C" fn`, or of a function
pointer type. The `exports` fuzz target drives every export with valid
pointers and arbitrary bytes, lengths, keys and values. The `node_options`
and `node_pack` fuzz targets drive the option slot reader and the result
packer of the Node module without Node. See [Security
checks](security-checks.md).

## Archive codec decision

### Decision

Keep three private decoder forks, `rustleaks-bzip2`, `rustleaks-rar-codec`
and `rustleaks-sevenz`, and work on narrow upstream changes. No evaluated
released crate meets the full archive boundary. The forks stay outside
`rustleaks-core`, and no codec type enters a public API.

| Fork | Upstream | Why it stays |
| --- | --- | --- |
| `rustleaks-bzip2` | `bzip2-rs 0.1.2` | Replaces input-dependent `unwrap`, `unreachable!` and assertions with structured errors, replaces `crc32fast` with an owned safe CRC, and checks the combined stream CRC. `bzip2 0.6.1` uses `libbz2-rs-sys`, a large unsafe boundary without cargo-vet coverage. |
| `rustleaks-rar-codec` | `rars 0.9.3` | Keeps only the RAR3 and RAR5 decoders, with checked arithmetic, fallible growth, Huffman checks, bounded VM programs and filters, and output limits. `rars` has no decoder-only feature; it brings writing, encryption, recovery, parallelism and file system code. |
| `rustleaks-sevenz` | `sevenz-rust2 0.20.2` | Removes encoder, writer, file system and AES code, and adds checked offsets, fallible allocation, bounded metadata and coder graph checks. `sevenz-rust2 0.22.2` with the needed codecs adds `zstd-sys`, a native linked library. These changes cannot be made with an extension trait around the upstream API. |

Fork provenance:

| Fork | Upstream archive SHA-256 | Upstream commit |
| --- | --- | --- |
| `rustleaks-bzip2 0.1.2-rustleaks.1` | `beeb59e7e4c811ab37cc73680c798c7a5da77fc9989c62b09138e31ee740f735` | `359904e0132d10acfe0896b878efbf4b137a3e0a` |
| `rustleaks-rar-codec 0.9.3-rustleaks.1` | `68ff174e95890b9e1c01601a93f35f60c017162fb1bd723dfef9f684ae2ffdb6` | `54e744d0e70998d1aea9b1ae8a9bc7eaecd127f3`, extracted at `1f4f885577485d954c5e9a470a728d0111dc6f11` with the same codec tree |
| `rustleaks-sevenz 0.20.2-rustleaks.1` | `29225600349ef74beda5a9fffb36ac660a24613c0bde9315d0c49be1d51e9c24` | `424ebdb8fa98b78b8e1c18f73c9add6972fe5496` |

Each fork keeps the upstream license next to its code:

- `rustleaks-bzip2` keeps MIT or Apache-2.0 (`LICENSE-MIT` and
  `LICENSE-APACHE`).
- `rustleaks-rar-codec` keeps the upstream `COPYING` grant, a short custom
  license. `Cargo.toml` names it with `license-file`, and `deny.toml`
  accepts it as `LicenseRef-Rustleaks-Rar-Codec` only while the hash of
  `COPYING` is unchanged.
- `rustleaks-sevenz` keeps Apache-2.0 (`LICENSE`).

The configured cargo-vet peers have no exact `safe-to-deploy` audit for the
evaluated replacement graphs. Publisher-wide trust and wildcard audits are
not an alternative.

### Fork changes

`rustleaks-bzip2`:

- Returns structured errors where the upstream decoder used `unwrap`,
  `unreachable!` or input assertions.
- Uses an owned, safe, non-reflected CRC-32 in `src/crc.rs`.
- Checks each block CRC and the combined stream CRC in `src/block/mod.rs`.
  The combined CRC is updated only after a block CRC passes, with a
  rotate-left followed by XOR.
- `src/block/tests.rs` covers empty, single-block and multi-block streams,
  output chunk sizes, changed block and combined CRCs, and a truncated final
  CRC.
- Decodes every stream of a concatenated input and rejects other data after
  the last stream.
- Buffers up to a worst-case compressed block, so blocks of incompressible
  data decode. `src/decoder/tests.rs` covers these cases with a small test
  encoder.

`rustleaks-rar-codec`:

- Keeps only the RAR3 and RAR5 decoder state machines (`src/codec/rar29.rs`
  and `src/codec/rar50.rs`). RAR1.3 and RAR2.0 are removed; RAR2 comes from
  `compcol`.
- Removes the container, writer, encryption, recovery, parallel and file
  system code, and every dependency.
- Adds checked arithmetic, fallible growth, Huffman checks, bounded RAR VM
  programs and filters, output limits set by the caller, and a PPMd model size limit set by the caller.
- The RAR3 and RAR5 encoders are compiled only for tests, which encode data
  and decode it back. They stay in place so the code is easy to compare with
  upstream. `rustleaks-sources` calls only the RAR3 and RAR5 decoders and the
  `crc32` module.
- Container parsing, CRC checks, panic containment and archive limits stay in
  `rustleaks-sources`.

`rustleaks-sevenz`:

- Keeps only the reader and the selected decoders. Encoder, writer, file
  system and AES code is removed.
- Uses an owned, safe CRC-32 in `src/crc.rs`.
- `src/reader.rs` adds checked offsets and sizes, fallible allocation,
  bounded metadata and a memory limit set by the caller.
- `src/reader.rs` checks the coder graph (`validate_coder_graph`) before any
  decoder is built; the graph fields in `src/block.rs` stay private to the
  crate.
- `tests/method_fixtures.rs` holds direct codec fixtures.
- `rustleaks-sources` checks next-header ranges and declared sizes before
  parsing, applies archive limits during iteration and contains panics. All
  7z input is rejected under `panic=abort`.

The archive boundary is implemented in
`crates/rustleaks-sources/src/archive.rs` and tested in
`crates/rustleaks-sources/tests/archive_sources.rs` and the `archive` fuzz
target.

### Replacement criteria

Reevaluate only a released registry version. A new evaluation resolves the
dependency graph again; do not reuse an old resolution. Each rule below must
hold:

- It supports the workspace MSRV and all eight declared targets.
- It is a released registry crate, not a Git dependency.
- It stays outside `rustleaks-core` and keeps its types private.
- It keeps the required formats and error classes. An intended behavior
  change needs separate approval.
- It keeps every archive resource, cancellation, path, link and panic-policy
  control.
- It adds no encoder, file system, async runtime or unrelated API.
- Every unsafe block, build script, native library, C or C++ build, `links`
  key, proc macro and target-specific dependency is listed.
- It passes native tests for every claimed format.
- It passes the archive unit and corpus tests, the CLI corpus replay,
  panic-abort checks, fuzzing and resource-limit tests.
- It meets the license, notice and source policy.
- It passes cargo-deny, RustSec and cargo-vet. Run `just security` on its
  exact locked graph.
- It clearly reduces the owned fork code or maintenance work.

One clear failure is enough to reject a candidate. An early rejection does
not waive the rest of the review if the candidate is considered again.

### Replacing a fork

A replacement is a separate dependency change that needs approval. Name the
exact crate, version, source, checksum, features, graph, licenses, unsafe and
native inventory, MSRV and compatibility result. After approval:

1. Run `just deps-repin`.
2. Review all Cargo and Bazel lockfile changes, including the four fuzz
   workspaces.
3. Remove the old crate and its targets. Keep licenses and notices.
4. Run the dependency, archive, corpus, fuzz, panic-abort, native,
   [clean-clone](../../CONTRIBUTING.md#clean-clone-checks), package and
   release checks.

Archive support must not shrink without notice.

Draft upstream changes must not be submitted without separate approval.
