---
name: rustleaks-build-maintenance
description: Maintain Rustleaks Bazel, rules_rust, Rust toolchain, crate-universe, target matrix, manifests, lockfiles, the pinned Node, Go, Python, npm and Alpine downloads, and the Just command interface while preserving Cargo packages and external consumers. Use for build, dependency-graph and pin maintenance, not ordinary Rust source changes.
---

# Rustleaks build maintenance

Read `docs/dev/architecture.md`, `docs/dev/dependencies.md`,
`MODULE.bazel`, `.bazelrc`, `justfile`, and
`crates/xtask/src/build_system.rs`. Bazel is the build authority. Cargo remains
the metadata, package, and named-tooling interface.

## Preserve the graph

- Keep first-party Cargo members, Bazel packages, feature profiles, tests,
  assets, and dependencies represented in both graphs.
- Keep `rustleaks-core` free of source, report, CLI, archive, Git, async,
  parallel, native-library, and C or C++ build requirements in its default
  graph.
- Keep all eight declared Rust targets explicit. Cross-build success is not
  native runtime support.
- Treat the workspace, four fuzz-workspace, crate-universe and Bazel module
  lockfiles as one reviewed boundary. Never hand-edit generated lock entries.
- Keep Just recipes small and cross-platform. Put nontrivial logic in tested
  Rust `xtask` code rather than Just or Bazel command strings.

Dependency, toolchain and `rules_rust` changes are listed under [Approval
boundaries](../../../AGENTS.md#approval-boundaries) and need maintainer
approval before the edit. The crate-universe dependency input counts as a
dependency change. Ordinary first-party Bazel target and feature
maintenance needs no approval, but it must keep and check the graph
contract.
Use only this public regeneration command after approval:

```sh
just deps-repin
```

Review every changed lockfile, including the four fuzz workspaces, dependency source and license changes, build
scripts, native links, unsafe inventory, MSRV, and target-specific selection.
Do not use an unlocked Cargo command to mask a Bazel or lock error.

## Refresh pinned tools and downloads

The pins and the approval rule are in [Pinned tools and
downloads](../../../docs/dev/dependencies.md#pinned-tools-and-downloads).

1. Run `cargo xtask pins check`. It lists dead URLs, failures and newer
   releases, and changes nothing.
2. Ask the maintainer once to approve every pin change, listed together.
   A bump of an existing pin needs approval too.
3. Change the pins in one pull request. Take each hash from the upstream
   checksum source: `SHASUMS256.txt` of the Node release, the go.dev JSON
   (`https://go.dev/dl/?mode=json`), the npm `dist.integrity` field, the
   `SHA256SUMS` file of the python-build-standalone release, the `.sha256`
   files of the Bazelisk release. Alpine publishes no file hash, so hash
   the `.apk` downloaded over HTTPS from `dl-cdn.alpinelinux.org`.
4. Change every copy of a version, such as the Bazelisk hashes in
   `crates/xtask/src/workflows.rs` or the nightly date in the xtask
   constants. Change the CPython aarch64 musl override with `rules_python`.
5. Run `just deps-repin` when a Bazel module changed. Run
   `cargo xtask release-artifact notices` when `MODULE.bazel`, `.bazelrc`
   or another input that it binds changed.
6. Run `cargo xtask pins check`, `just ci` and `just security`. A Node or
   Alpine change also needs the musl lanes, which run every Node test with
   the pinned Alpine libraries.

## Validate

Start with the affected Bazel package and contract checks. Inspect the public
interface and resolved metadata with:

```sh
just doctor
cargo metadata --locked --format-version 1
bazelisk test //crates/xtask:xtask_unit_test
```

Finish graph, manifest, lockfile, toolchain, feature, target, or packaged-asset
changes with:

```sh
just ci
just security
```

Add the commands that the [local
workflow](../../../CONTRIBUTING.md#local-workflow) table names for the change,
such as `just package-check` or `cargo xtask qualify`. Run the [clean-clone
checks](../../../CONTRIBUTING.md#clean-clone-checks) when self-contained
builds, lockfiles, build rules, assets, features, toolchains, repository
configuration or clean-test tools can change.

Report versions before and after, approval, changed graph edges and files,
lock regeneration, package contents and consumers, eight-target compile
results, native tests actually run, commands and results, and remaining risks.
