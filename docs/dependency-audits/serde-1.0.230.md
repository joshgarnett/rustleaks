# serde 1.0.230 dependency review

Review date: 2026-12-08. Reviewer: Claude Code. This review covers
`serde`, `serde_core` and `serde_derive`, which upstream releases together
with one version. Baseline: the full 1.0.229 audits of
[`serde`](core-serde-batch-10.md), [`serde_core`](core-serde-core-batch-9.md)
and [`serde_derive`](core-serde-derive-batch-8.md).

## Evidence and scope

The registry archives of the three crates at 1.0.229 and 1.0.230 were
downloaded from crates.io and matched against their Cargo checksums before
review:

| Archive | SHA-256 |
| --- | --- |
| `serde-1.0.229.crate` | `4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba` |
| `serde-1.0.230.crate` | `8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9` |
| `serde_core-1.0.229.crate` | `67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48` |
| `serde_core-1.0.230.crate` | `10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28` |
| `serde_derive-1.0.229.crate` | `e7a5d71263a5a7d47b41f6b3f06ba276f10cc18b0931f1799f710578e2309348` |
| `serde_derive-1.0.230.crate` | `b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e` |

| New archive | Bytes | Members |
| --- | --- | --- |
| `serde-1.0.230.crate` | 83,171 | 33 |
| `serde_core-1.0.230.crate` | 62,430 | 27 |
| `serde_derive-1.0.230.crate` | 59,724 | 36 |

All members of the new archives are regular files with mode `0644`. Each
VCS record names upstream commit
`0233d417233589e5429d6235cacdb93d738d543a`, with the paths `serde`,
`serde_core` and `serde_derive`, and the upstream tag `v1.0.230` points to
that commit. The 1.0.229 records name the commit of tag `v1.0.229`. In each
new archive, every member except the three that Cargo writes matches the
upstream tree at that commit byte for byte: 29 of 33 for `serde`, 23 of 27
for `serde_core` and 32 of 36 for `serde_derive`, with `Cargo.toml.orig`
matching the upstream `Cargo.toml`. The upstream license files, READMEs and
`serde/src/core` are symbolic links, and they are compared by the files
they point to, as Cargo packages them. The three files that Cargo writes
are the normalized `Cargo.toml`, `Cargo.lock` and `.cargo_vcs_info.json`.
crates.io names the same publisher for 1.0.229 and 1.0.230. This shows
source identity, not signed provenance.

The review covered every file that differs between the two versions of each
archive. No file is added or removed.

- `serde`: the build script and five files under `src/` outside `src/core`
  (10 lines added, 21 removed). `src/core` is byte-identical to `src` of
  `serde_core`, in 1.0.229 and in 1.0.230, so its six changed files are
  the `serde_core` changes.
- `serde_core`: the build script and six files under `src/` (34 lines
  added, 60 removed).
- `serde_derive`: three files under `src/` (1 line added, 3 removed).
- For each crate: both manifests, the package lockfile and the VCS record,
  and the README of `serde` and `serde_derive`, which changes only its
  badges.

It also covered the Rustleaks call sites. It does not repeat a review of
unchanged source, and it does not claim execution of the upstream test
suites.

A fresh query of the configured cargo-vet peers on the review date found no
audit of 1.0.230 for any of the three crates. Three peers trust the
publisher as a whole, which the Rustleaks policy does not accept, and each
of those trust periods ends before 1.0.230 was published.

No dependency, feature, `links` declaration, native code or proc macro is
added. The manifest changes are the version, the exact `=1.0.230`
requirements between the three crates, and the `rust-version` of `serde`
and `serde_core`, which rises from 1.56 to 1.71. `serde_derive` already
declared 1.71. Rustleaks requires Rust 1.97 and builds with 1.97.1. All
license files are byte-identical to 1.0.229, and the license is still
`MIT OR Apache-2.0`. Rustleaks keeps its `serde = "1"` requirement with the
`derive` feature. The selected features are the same in the root lockfile,
the four fuzz lockfiles and the Bazel lock: `default`, `derive`,
`serde_derive` and `std` for `serde`; `alloc`, `result` and `std` for
`serde_core`; and `default` for `serde_derive`.

## Yank and advisories

crates.io marks `serde`, `serde_core` and `serde_derive` 1.0.229 as yanked.
Cargo keeps a yanked version in an existing lockfile, but it does not
select one for a new lockfile. The package consumer check of
`just release-dry-run` resolves a new lockfile with
`cargo generate-lockfile --offline`, so it failed while the lockfiles named
1.0.229.

The 1.0.230 release notes list two changes, upstream #3133 and #3140, and
give no reason for the yank. Upstream issue #3141 asks for one, and a
comment there points to #3088. In #3088, Cargo's resolver for older
compilers selected `serde_derive` 1.0.229, which needs Rust 1.71, through
the version lock of `serde_core`, which declared Rust 1.56. #3140 closes
#3088 by raising the `rust-version` of `serde` and `serde_core` to 1.71.
Rustleaks requires Rust 1.97, so #3088 did not affect it.

No RustSec advisory names any of the three crates.

## Changes that selected code reaches

Most of the delta deletes support for compilers older than Rust 1.71. In
1.0.229, the build scripts of `serde` and `serde_core` set the cfgs
`no_serde_derive` below Rust 1.71, `no_core_cstr` below 1.64, and
`no_target_has_atomic`, `no_std_atomic` and `no_std_atomic64` below 1.60.
They set none of them when they cannot read the compiler version. Rustleaks
builds with Rust 1.97.1 under Bazel and Cargo, so none of these cfgs was
set for 1.0.229 either. Every branch that 1.0.230 deletes was not compiled
in Rustleaks, and every condition that it shortens was already true.

- Build scripts: both now use `let ... else` to read the compiler version
  and no longer declare or set the five cfgs. `serde_core` no longer reads
  `TARGET`. Each script reads only `OUT_DIR`, `CARGO_PKG_VERSION_PATCH`
  and `RUSTC`, runs the compiler only with `--version`, and writes only
  `private.rs` into `OUT_DIR`. It opens no network connection. This
  replaces the statement in the `serde_core` 1.0.229 audit that the build
  script reads the target variable.
- `serde_core` `crate_root.rs`: `CStr` is now always `core::ffi::CStr`.
  With `std`, it was `std::ffi::CStr`, which is the same type. The atomic
  re-exports keep their `target_has_atomic` conditions.
- `serde_core` `de/impls.rs` and `ser/impls.rs`: the `CStr`, `CString` and
  `Box<CStr>` implementations lose the `no_core_cstr` condition. The two
  `atomic_impl!` calls become one, and each implementation keeps its
  `target_has_atomic` condition, so the same atomic types have
  implementations.
- `serde_core` `de/mod.rs`, and `serde` `private/de.rs` and
  `private/ser.rs`: error messages use inline format arguments. The text is
  the same.
- `serde_core` `de/mod.rs` and `private/mod.rs`, and `serde` `lib.rs` and
  `private/mod.rs`: the private `Content` support, the `tri!` macro and the
  private `de` and `ser` modules that derived code calls lose the
  `no_serde_derive` condition.
- `serde` `private/de.rs`: `flat_map_take_entry` uses `is_some_and` instead
  of `map_or(false, ..)`, with the same result. Rustleaks reaches this
  function when it loads a configuration, because `RawGlobalAllowlist` has
  a `#[serde(flatten)]` field.
- `serde_derive` `de.rs` and `ser.rs`: the inherent `impl` blocks generated
  for `#[serde(remote = "...")]` no longer have `#[automatically_derived]`.
  Upstream #3133 says that the attribute has meaning only on trait
  implementations, which keep it. No first-party code uses `remote`, so the
  code generated for Rustleaks types is unchanged.
- `serde` `integer128.rs`: the deprecated macro `serde_if_integer128`, which
  has no effect, now gives `since = "1.0.187"` in its `deprecated`
  attribute. Rustleaks does not use it.
- The `html_root_url` attribute of each crate names the new version.

The first-party uses are the derived and hand-written implementations in
`rustleaks-core`: the raw configuration types in `config/raw.rs` (`alias`,
`default`, `flatten`, `rename` and `rename_all`), the `Serialize`
implementations of the report model in `model.rs`, and the baseline
visitor in `session.rs`. They do not use `CStr`, `CString`, atomic types
or `remote`.

## Changes outside the selected features

- `unstable`: `serde_core` no longer turns on the nightly `never_type`
  feature, and `serde` no longer turns it on for its documentation build.
  Upstream notes that `never_type` is stable in nightly Rust. The
  implementations for `!` keep the `unstable` condition. Rustleaks does not
  select `unstable`.
- `alloc` without `std`: `CString` and its implementations lose the
  `no_core_cstr` condition. Rustleaks selects `std`.

## Unsafe code

`serde_core` has the same two unsafe blocks as 1.0.229, on unchanged lines:
the fixed-buffer UTF-8 conversion in `format.rs` and the IPv4 formatting in
`ser/impls.rs`. `serde` has the same two in its copy of that source.
`serde_derive` has none. No unsafe code is added or removed.

The package lockfiles name newer versions of `proc-macro2`, `quote`, `syn`
and `unicode-ident`. Cargo does not use them for Rustleaks builds, which
keep `proc-macro2 1.0.107`, `quote 1.0.47`, `syn 3.0.9` and
`unicode-ident 1.0.27`.

## Validation boundary

`cargo vet --locked` passes with the three delta records. Without them it
reports the three crates as missing `safe-to-deploy`. The cargo-geiger
package list in `crates/xtask/src/security.rs` now names
`serde_core@1.0.230`, and `just security` matched the inventory against
it. `just ci` built and tested the workspace with the new crates under
Bazel, and `just release-dry-run` resolved a new consumer lockfile with
them. Source review does not replace the format, build, lint, test,
package, advisory or target checks for the integrated change.
