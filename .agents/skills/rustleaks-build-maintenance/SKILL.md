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
- Keep the crate boundaries in [Design
  rules](../../../docs/dev/architecture.md#design-rules) and
  [Crates](../../../docs/dev/architecture.md#crates). The default graph of
  `rustleaks-core` has no C or C++ build step.
- Keep all eight declared Rust targets explicit.
  [Platforms](../../../docs/dev/testing.md#platforms) says what a cross build
  proves.
- Treat the workspace, four fuzz-workspace, crate-universe and Bazel module
  lockfiles as one reviewed boundary. Never hand-edit generated lock entries.
- Keep Just recipes small and cross-platform. Put nontrivial logic in tested
  Rust `xtask` code rather than Just or Bazel command strings.

A new dependency, pin, download or download host, a semver-incompatible
update, and a change of the Rust toolchain, `rules_rust` or the Bazel minor
version need maintainer approval before the edit, as [Approval
boundaries](../../../AGENTS.md#approval-boundaries) says. A semver-compatible
update of an existing pin or crate needs only normal review: the same major
version, and for a 0.x version the same minor version. A crate update also
needs `cargo vet` to pass. The crate-universe dependency input counts as a
dependency. Ordinary first-party Bazel target and feature maintenance needs
no approval, but it must keep and check the graph contract.
Regenerate the lockfiles only with:

```sh
just deps-repin
```

Review every changed lockfile, including the four fuzz workspaces. Check
dependency sources, licenses, build scripts, native links, the unsafe
inventory, the MSRV and target-specific selection. Do not use an unlocked
Cargo command to hide a Bazel or lock error.

## Dependabot pull requests

A Dependabot pull request is a dependency update. A semver-compatible
update needs normal review, and for a crate `cargo vet` must pass. A
semver-incompatible update needs approval. It changes only a `Cargo.lock`,
`rust-toolchain.toml` or a workflow, and its checks fail until the files
generated from them follow. On its branch or a new one, run
`just deps-repin` and `cargo xtask release-artifact notices`. For a crate
update, `just security` must pass `cargo vet --locked`. Commit the results
with the update. The four fuzz lockfiles get their own grouped pull
request; check whether the same update applies to the root lockfile, and
the other way round.

## Refresh pinned tools and downloads

[Refreshing pins](../../../docs/dev/dependencies.md#refreshing-pins) has the
procedure and the checklist for the pull request body. A semver-compatible
update of an existing pin needs normal review. A new pin, line, download or
download host, a semver-incompatible update, the Rust toolchain,
`rules_rust` and the Bazel minor version need maintainer approval first.

## Check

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
