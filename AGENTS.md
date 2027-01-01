# Rustleaks repository instructions

## Repository contract

Rustleaks is an independent secret scanner in Rust. It started from Gitleaks
commit `b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b` and does not track Gitleaks.
These keep working and keep their meaning, as Rustleaks behavior:

- the configuration format, ignore files, baselines, allow comments,
  fingerprints, exit codes and report fields;
- the commands, flags, environment variables and file names, including the
  legacy Gitleaks names listed in
  [Moving from Gitleaks](docs/user/moving-from-gitleaks.md#names-to-use).

Findings can change when Rustleaks finds more or gives a clearer result. A
change that makes Rustleaks miss a secret it found before needs maintainer
approval. Help, usage, error wording, logs, the banner, summaries, and JSON
key or CSV column order are presentation.

Do not use Go or Gitleaks to create expected values.

Keep each crate to the job that [Crates](docs/dev/architecture.md#crates)
gives it. `rustleaks-core` stays independent of archives, Git, reports, the
CLI, async runtimes and native libraries, and reads files only through the
two helpers that [Design rules](docs/dev/architecture.md#design-rules) names.

The built-in rules are the Gitleaks-based rules in
`crates/rustleaks-core/default/gitleaks.toml` and the Rustleaks rule files
beside it. A rule change edits the existing rule file and keeps its ID, such
as `rustleaks-providers-v1`; [Rule authoring](docs/dev/rule-authoring.md)
says how. Test data, including cases recorded from Gitleaks and copied
fixtures, is under `testdata/`; see [its README](testdata/README.md).

## Commands

Run commands from the repository root. Just is the public interface. Bazel is
the authority for builds, tests, lint, formatting, documentation and target
compilation.

| Need | Command |
| --- | --- |
| Run one test | `bazelisk test //crates/rustleaks-core:engine_test` |
| Run all first-party tests | `just test` |
| Check Rust formatting | `just format` |
| Apply Rust formatting | `just fmt` |
| Lint, prose, docs, build and target checks | `just check` |
| Check workflows, local actions and shell scripts | `just actionlint` |
| Run before opening a pull request | `just ci` and `just security` |

[Local workflow](CONTRIBUTING.md#local-workflow) owns the command for each
kind of change, the clean-clone checks and the allowed Cargo commands. Never
use Cargo to bypass a failed Bazel action. [Releasing](docs/dev/releasing.md)
owns the release candidate checks. [Platforms](docs/dev/testing.md#platforms)
says what a target support claim needs; cross-compilation proves only
compilation.

## Invariants

- Any change to findings, spans or fingerprints needs a Rust test and a
  [changelog entry](CONTRIBUTING.md#changelog).
- Write expected values from the intended behavior, never from current
  output, and never hide a functional difference with normalization. A
  presentation change updates its test expectation and needs no maintainer
  approval. [Rules for tests](docs/dev/testing.md#rules-for-tests) and
  [Test data](docs/dev/testing.md#test-data) own the details, including the
  cases under `testdata/`.
- Keep detection synchronous, in-memory, `Send + Sync`, and free of implicit
  file, environment, log, async-runtime or process-global behavior. It
  starts no detached or background thread. The only thread it starts
  compiles one complex pattern on a larger stack and is joined before the
  call returns; see [Regex
  compilation](docs/dev/engine-internals.md#regex-compilation-and-caches).
- Keep C and C++ build steps and dependency implementation types out of the
  default engine graph and public API.
- Do not hand-edit generated files: corpora, inventories, snapshots,
  lockfiles and the notice catalog under `release/licenses/`. Preserve
  bytes, modes, symlinks, provenance, hashes, adjacent licenses and `NOTICE`
  attribution for copied configuration and fixtures.
- Use only synthetic values or reviewed upstream fixtures in tests, examples,
  fuzz seeds and issues. Build a value that looks like a real credential as
  [Synthetic secret values](docs/dev/testing.md#synthetic-secret-values)
  says. Treat findings and crash artifacts as sensitive.
- Owned crates forbid unsafe Rust, except `rustleaks-ffi`. Detection stays in
  safe `rustleaks-core` code. Follow [Unsafe code in
  rustleaks-ffi](docs/dev/dependencies.md#unsafe-code-in-rustleaks-ffi),
  which also says how that crate is reviewed with the Go, Python and Node
  bindings.
- Apply the [threat model](docs/dev/threat-model.md),
  [resource limits](docs/user/resource-limits.md) with
  [engine internals](docs/dev/engine-internals.md), and the
  [dependency policy](docs/dev/dependencies.md) when their boundaries change.
- Write concise factual prose. Do not include marketing claims, em dashes,
  emojis, private context, change history outside `CHANGELOG.md`, or
  unsupported compatibility, security, performance, platform or readiness
  claims.

## Issues, commits and pull requests

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for what belongs in an issue, issue
labels, the commit subject grammar, types and scopes, commit contents, the
checks before committing, and pull request and merge rules.

GitHub issues hold all open work, and each open issue has one priority
label. To find work, take `priority: high` first, then `priority: medium`:

```sh
gh issue list --label "priority: high"
gh issue list --label "priority: medium"
```

Before starting an issue, read it with its comments and run its
reproduction on current `main`. If it no longer holds, or its facts are
stale, update or close the issue first. Each issue must stand on its own for
a reader with no other context. A pull request that resolves an issue says
`Closes #N`. Work that you find and do not do goes into a new issue draft,
not into a plan file or a comment on an unrelated issue. The `github-issue`
skill has the steps and says when you may file or edit an issue.

## Skills

Task procedures are in `.agents/skills/<name>/SKILL.md`. Before a task of
one of these kinds, read the matching skill: rule maintenance, build
maintenance, release work, security audit, and GitHub issues, commits, pull
requests, reviews and merges.

## Approval boundaries

Stop for maintainer approval before:

- allowing unsafe Rust in a crate other than `rustleaks-ffi`;
- adding a dependency, a pin, a download or a download host; making a
  semver-incompatible update of a dependency or pin; or changing the Rust
  toolchain, `rules_rust` or the Bazel minor version. A semver-compatible
  update of an existing pin or crate needs only normal review.
  Semver-compatible means the same major version, and for a 0.x version
  the same minor version. A crate update qualifies only when `cargo vet`
  passes. See [Pinned tools and
  downloads](docs/dev/dependencies.md#pinned-tools-and-downloads);
- changing GitHub settings or ownership;
- enabling paid services;
- accepting a security exception;
- removing a supported command, flag, environment variable or file name,
  including a legacy Gitleaks name;
- changing the meaning of a configuration, report field, error class or exit
  code. Error classes include `rustleaks-core` error kinds, such as the
  `ConfigError` kinds, and the error types, kinds and codes of the Go,
  Python and Node packages;
- making Rustleaks miss secrets that it found before;
- selecting a release version;
- creating or publishing a release or crate, pushing to the Homebrew tap,
  the Scoop bucket or `joshgarnett/rustleaks-go`, uploading to PyPI, or
  publishing to npm;
- changing a release or trusted publishing setting; or
- using a credential.

[Approvals](docs/dev/releasing.md#approvals) says what each release approval
must name. A local dry run does not authorize publication. A change to the
built-in rules needs normal review, tests and a
[changelog entry](CONTRIBUTING.md#changelog). It needs maintainer approval
only when it makes Rustleaks miss a secret.
