# Dependency maintenance review, 2027-01-02

Review date: 2027-01-02. Reviewer: Claude Code.

This note holds the re-review of the standing `compcol` exemption for the
update from 0.8.1 to 0.8.3. It builds on the
[0.8.1 review](maintenance-2026-12-07.md#compcol) that the
[index](README.md) lists.

## Evidence and scope

The registry archives were downloaded from crates.io and matched against
the checksums in the lockfiles before review:

| Archive | SHA-256 |
| --- | --- |
| `compcol-0.8.1.crate` | `84c330b7f7245f93b23e795915fb19a6b8ed7cab7c4ae76eeccd3fd2e0c0ffc7` |
| `compcol-0.8.3.crate` | `bbbbf6bd3532a52d89b1247fce23780714c161dbd6adbaca6760517e1d61bafc` |

The crates.io index lists neither version, nor the skipped 0.8.2, as
yanked. 0.8.4 exists; the maintainer approved 0.8.3.

Every member of the new archive is a regular file. Its VCS record names
commit `4c6d887b1b59bfa33ed1f5c4ccddad6094cddbee`, which the upstream tag
`v0.8.3` points to. The archive matches the upstream tree at that tag byte
for byte, apart from the files that Cargo writes (the normalized
`Cargo.toml`, `Cargo.lock` and `.cargo_vcs_info.json`), and its
`Cargo.toml.orig` matches the upstream `Cargo.toml`. The tag also holds a
`fuzz` folder and `tools/footprint`, which are not packaged. This shows
source identity, not signed provenance.

Against 0.8.1, the archive has 143 changed and 22 added files and none
removed. The review covered every changed and added file for unsafe code,
build scripts, dependencies, process and network use, and it covered the
files that Rustleaks compiles line by line. It does not claim execution of
the upstream test suites.

## compcol

`compcol` is not audited. The standing cargo-vet exemption covers it, and
the version change reopens that decision, as
[Exemptions](../dev/security-checks.md#exemptions) says. The maintainer
approved on 2027-01-02 to move the exemption from 0.8.1 to 0.8.3 with the
same scope, after this review.

With `alloc` and `rar2`, the crate compiles `error`, `traits`, `limit`,
`vec` and `rar2`. `src/lib.rs` is byte-identical to 0.8.1 and keeps
`forbid(unsafe_code)`. Of the compiled files, only two change, both in
documentation comments:

- `src/traits.rs` adds a paragraph to the `Decoder` documentation: only
  `output[..written]` holds decoded bytes after a call, and a decoder may
  use the rest of the buffer as scratch space. The RAR2 decoder is
  unchanged. Rustleaks passes only the unwritten tail of its buffer to
  each call and keeps the buffer only when the decoder has filled it.
- `src/rar2/bitreader.rs` changes one intra-doc link.

The other changes are in modules that features Rustleaks does not select
gate, such as `brotli`, `bwt`, `bzip2`, `deflate64`, `hpack`, `lzma`,
`lzx`, `ppmd`, `rar3`, `rar5` and `zstd`, and in tests, examples,
benchmarks, the README, the changelog and upstream CI files. The upstream
changelog lists hpack state export and import (0.8.3), streaming PPMd and
BCJ2 decoders, LZMA2 encoder settings and Brotli encoder work (0.8.2), and
fixes in deflate, bwt, zstd, deflate64 and lzx.

The review found no new unsafe code: the only `unsafe` in the package is
still the memory map in the `compcol` command-line tool, which needs the
`factory` feature, and one comment that mentioned unsafe casts is gone. No
build script is added; the manifest keeps `build = false`. The dependency
list is unchanged: `memmap2` and `tokio` stay optional, and `flate2`,
`lzfse_rust` and `tokio` stay development dependencies. The normalized
manifest adds only a test target. No file adds network or process use.
`LICENSE` is byte-identical, and the declared license, edition and Rust
version (MIT, 2024, 1.95) are unchanged. The bzip2 notice issue in the
[0.7.8 review](compcol-0.7.8.md#license-scope) and the 32-bit concern in an
unselected codec are unchanged.

The exemption therefore moves to 0.8.3 with the same scope: exactly
`alloc` and `rar2`, the eight maintained 64-bit targets, outside the core
graph, and no redistribution of unselected codec sources.
`COMPCOL_EXEMPTION_VERSION` and `COMPCOL_EXEMPTION_SHA256` in
`crates/xtask/src/security.rs` name 0.8.3 and its archive checksum. Reopen
it under the same conditions.

## Validation boundary

`cargo vet --locked` passes with the moved exemption, and `just security`
checks its scope. The archive tests of `rustleaks-sources` pass with 0.8.3.
Source review does not replace the format, build, lint, test, package,
advisory or target checks for the integrated change.
