# Dependency maintenance review, 2026-12-07

Review date: 2026-12-07. Reviewer: Claude Code.

This note holds delta audits of `brotli-decompressor`, `lzma-rust2`,
`toml`, `toml_parser`, `rawzip` and `sha2`, and the re-review of the
standing `compcol` exemption. Each delta builds on the audit of the older
version that the [index](README.md) lists.

## Evidence and scope

The registry archives of the old and new versions were downloaded from
crates.io and matched against the checksums in the lockfiles before review:

| Archive | SHA-256 |
| --- | --- |
| `brotli-decompressor-6.3.2.crate` | `cc031cd87c6529082b0b65c604e86af0ed7744841b17ccfe60b1e31fa606179e` |
| `brotli-decompressor-6.4.2.crate` | `968e28b51837a735d00f25c8d10cca6ab376cec4813a65bb8eab1bbce97502c2` |
| `lzma-rust2-0.25.0.crate` | `ef1d73c59a56771343712b22ea5615092c612c16ba291c0979e3105dfeec4890` |
| `lzma-rust2-0.26.0.crate` | `4c7861572250348d13073a9035c6a83f3e583ec9a76a65ce92f338fe1107d8f5` |
| `toml-1.2.1+spec-1.1.0.crate` | `d5755c51863cdac711f1956baf8eb9588e060755f7d3c4c979e70ea1e1f32cd7` |
| `toml-1.2.3+spec-1.1.0.crate` | `26b1f26e9485c1fa43ee89fe76e9f3fb9e2e52bb227f8594b4d687496b83d073` |
| `toml_parser-1.1.5+spec-1.1.0.crate` | `baa693a8032d7e1cada7d0041e96126df243179ff061456783ac7f12bda4744c` |
| `toml_parser-1.1.7+spec-1.1.0.crate` | `0bb28d6e049a9766c3bd91a8326e6179f5b132dec87906bb97018ef7a2f3431a` |
| `rawzip-0.5.2.crate` | `ac9999039f74cd73c03158cddfe4362991703c74efe5ce5c8073026f80a5e48c` |
| `rawzip-0.5.3.crate` | `ebe3170012078772481d436f07d89252ed3334a1173de1ea99247459a2931313` |
| `sha2-0.11.1.crate` | `47d7069beb7d6ac7b9acd1039986e73443f24234f41074da099d6f994ac9ad19` |
| `sha2-0.11.3.crate` | `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` |
| `compcol-0.8.0.crate` | `f4be160df80e77bdf4902bb026c6a0f6c700ec7793379c26305d45e293e17b8c` |
| `compcol-0.8.1.crate` | `84c330b7f7245f93b23e795915fb19a6b8ed7cab7c4ae76eeccd3fd2e0c0ffc7` |

The crates.io index lists none of the new versions as yanked. `sha2`
0.11.2, which this update skips, is yanked.

Every member of each new archive is a regular file. The VCS record of each
new archive names the commit that the upstream release tag points to. Each
archive matches the upstream tree at that tag byte for byte, apart from the
files that Cargo writes (the normalized `Cargo.toml`, `Cargo.lock` and
`.cargo_vcs_info.json`), and each `Cargo.toml.orig` matches the upstream
`Cargo.toml`. This shows source identity, not signed provenance.

| Package | Tag | Commit | Members | Same as the tag |
| --- | --- | --- | ---: | ---: |
| `brotli-decompressor` 6.4.2 | `6.4.2` | `e41b4179f5c500f1d7d4df8c38ac8d6d616fab4e` | 50 | 46 |
| `lzma-rust2` 0.26.0 | `v0.26.0` | `3913b2421ca9f933eb7550ee802375e55dbd05ff` | 99 | 95 |
| `toml` 1.2.3 | `toml-v1.2.3` | `23bd8f1290ba88362568a322c21725986a67d37e` | 46 | 42 |
| `toml_parser` 1.1.7 | `toml-v1.2.3` | `23bd8f1290ba88362568a322c21725986a67d37e` | 22 | 18 |
| `rawzip` 0.5.3 | `v0.5.3` | `33cab5aff0bf7600ad2d59763e2eceff1a5d8c3a` | 88 | 82 |
| `sha2` 0.11.3 | `sha2-v0.11.3` | `9efc7ca3478f4618751e7ad3391f86e774d753f1` | 47 | 43 |
| `compcol` 0.8.1 | `v0.8.1` | `9d289b3bd0754424d8316264b0a6f58e37fa1fad` | 397 | 393 |

The two `rawzip` members that are not in the upstream tree are Git ref
files, `.git/refs/heads/docs` and `.git/logs/refs/heads/docs`. 0.5.2 has
the same two files, byte for byte. They are not compiled.

The review covered every file that differs between the old and new
archives: production Rust, manifests, licenses and changelogs, and the
packaged tests and assets for their role. It also covered the Rustleaks
call sites. It does not repeat a review of unchanged source, and it does
not claim execution of the upstream test suites.

The audit files of the five configured cargo-vet peers, downloaded on the
review date, hold no audit of any of the seven new versions. Bytecode
Alliance and Mozilla trust the publisher of `toml` and `toml_parser` as a
whole, which the Rustleaks policy does not accept.

No dependency, feature, build script, `links` key, proc macro or native code
is added. Every manifest keeps `build = false`. Every license file is
byte-identical to the old version, and the declared licenses are unchanged.
The declared Rust versions are unchanged: `lzma-rust2`, `toml`,
`toml_parser` and `rawzip` 1.85, `sha2` 1.88 and `compcol` 1.95.
`brotli-decompressor` declares none and uses the 2015 edition.

Rustleaks compiles these features, in the all-features Cargo graph and in
the Bazel lock:

| Package | Features | Use in Rustleaks |
| --- | --- | --- |
| `brotli-decompressor` | `std`, `alloc-stdlib` | The streaming `Decompressor` reader for Brotli files and 7z Brotli coders |
| `lzma-rust2` | `std`, `xz`, `lzip`, `sha2` | `XzReader`, `LzipStream`, and `LzmaReader`, `Lzma2Reader` and the BCJ, BCJ2 and delta filters for 7z |
| `toml` | `default`, `display`, `parse`, `serde`, `std` | Configuration parsing in `rustleaks-core`, and `xtask` |
| `toml_parser` | `alloc`, `std` | Through `toml` |
| `rawzip` | `alloc`, `std` | ZIP reading through `ZipArchive` |
| `sha2` | `alloc`, `default`, `oid` | XZ SHA-256 checks through `lzma-rust2`, and `xtask` |
| `compcol` | `alloc`, `rar2` | RAR2 decoding |

The root lockfile and the `rustleaks-sources` fuzz lockfile lock all seven
packages. The `rustleaks-core`, `rustleaks-ffi` and `rustleaks-report` fuzz
lockfiles lock only `toml` and `toml_parser`. There `toml` moves from 1.2.0,
and `serde_spanned` and `toml_datetime` move from 1.1.2 to 1.1.3, because
`toml` 1.2.3 requires at least 1.1.3 of each. The root lockfile already
locks those versions, and the
[2026-11-20 review](maintenance-2026-11-20.md) covers those deltas.

## Reviewed deltas

| Package | Versions | Production source | Result |
| --- | --- | --- | --- |
| `toml` | 1.2.1+spec-1.1.0 to 1.2.3+spec-1.1.0 | None | The `toml_parser` floor moves to 1.1.7 |
| `toml_parser` | 1.1.5+spec-1.1.0 to 1.1.7+spec-1.1.0 | 2 files, 109 lines added, 19 removed | Fixes a stack overflow that Rustleaks configuration parsing reached |
| `lzma-rust2` | 0.25.0 to 0.26.0 | 4 files, 125 lines added, 10 removed | An LZMA2 chunk that may not follow the one before it fails at its control byte; encoder-only progress counter |
| `sha2` | 0.11.1 to 0.11.3 | 24 files, 924 lines added, 582 removed | Software backends rewritten; AVX2 SHA-512 backend loses two unsafe casts and requires BMI1 and BMI2; big-endian AArch64 fix |
| `brotli-decompressor` | 6.3.2 to 6.4.2 | 5 files, 618 lines added, 104 removed | Faster ring buffer growth up to the window; block counters only for categories that can switch; dictionary-only changes; FFI changes outside the selected features |
| `rawzip` | 0.5.2 to 0.5.3 | 10 files, 942 lines added, 182 removed | Panic-free slice paths, zip64 prelude recovery, interrupted-read retries and writer fixes, all in safe Rust |
| `compcol` | 0.8.0 to 0.8.1 | 13 files, none compiled by Rustleaks | Covered by the standing exemption, not an audit. See [compcol](#compcol) |

## toml and toml_parser

`toml` 1.2.1 to 1.2.3 changes only the manifest: its `toml_parser` floor
moves from 1.1.5 to 1.1.7. No Rust file changes.

`toml_parser` changes `src/parser/document.rs` and `src/parser/event.rs`,
with a new test module. The changes are safe Rust, and no line of the
delta has `unsafe`.

- 1.1.6: `ignore_to_value_close` skips an array or inline table that the
  grammar does not allow at that place. In 1.1.5 it sent the closing
  event to the receiver itself. Two of its four callers, for a container
  where an inline table needs a key and where it needs a comma, sent no
  opening event first. `RecursionGuard` lowers its depth count on each
  closing event, so each such container lowered the count by one, and
  later nesting could go that far past the limit. The function now returns
  the span of the close. The two callers that sent an opening event send
  the closing event, and the other two send an error event.
- 1.1.7: `RecursionGuard` also counts the parts of a dotted key, and sends
  an error event for each part past the limit, with one error report. The
  count restarts at `=` and at the end of a table header.

`toml` without the `unbounded` feature wraps its event receiver in
`RecursionGuard` with a limit of 80 (`src/de/parser/mod.rs`), then builds
the document from the events recursively. Rustleaks parses every
configuration with `toml::from_str::<toml::Value>` in
`ConfigLoader::parse_toml`, also a `.rustleaks.toml` or `.gitleaks.toml`
that it reads from the scanned folder, up to `MAX_CONFIG_FILE_BYTES`
(16 MiB). It has no nesting check of its own before that call.

A scratch program made the same call, once built with `toml` 1.2.1 and
`toml_parser` 1.1.5 and once with 1.2.3 and 1.1.7. The inputs were
synthetic, 400 KB to 1.2 MB: an inline table that holds 100,000 or 200,000
`[]` or `{}` pairs, followed by arrays or inline tables nested as deep. With
the old versions the process aborted with a stack overflow. With the new
versions the call returns a parse error. So the 1.1.6 fix reaches Rustleaks:
before it, such a configuration file in a scanned folder could stop the
process. `misplaced_containers_do_not_raise_the_nesting_limit` in
`crates/rustleaks-core/tests/config.rs` keeps that case.

`toml` 1.2.1 already rejects a key path of 80 or more parts in
`src/de/parser/key.rs`, without recursion. The same program returned an
error with both versions for a dotted key, a table header and an inline
table key of 1,000,001 parts; only the message changes. So the 1.1.7 fix
does not change a crash in Rustleaks.

## lzma-rust2

0.26.0 is semver-incompatible with 0.25.0. The maintainer approved the
update on 2026-12-07. The release adds an API and changes one decoder
check; no public item that Rustleaks calls changes its signature.

Rustleaks selects `std`, `xz` and `lzip`, and `sha2` follows from `xz`. It
does not select `encoder` or `optimization`, so the crate root keeps
`forbid(unsafe_code)`. No line of the delta has `unsafe`.

`src/lzma2_reader.rs` has 25 changed lines, 17 added and 8 removed, of
which 5 are comments or blank:

- `Lzma2Reader::decode_chunk_header`, which `XzReader` and the 7z LZMA2
  coder use: a control byte from `0x80` to `0xBF` while new properties are
  needed now fails with `corrupted input data (LZMA2:1)` before the four
  size bytes are read. Before, the size bytes were read first, so a stream
  cut short there failed with an end-of-file error, and the chunk sizes
  were stored before the error. The same input still fails; only the
  error text can change. `Failure::decode_io` in `rustleaks-sources` turns
  either error into a decode failure.
- `Lzma2Stream`, which only `XzStream` uses: the same checks for a needed
  dictionary reset and for needed properties move ahead of the wait for
  the rest of the chunk header. Rustleaks calls neither type. The code is
  compiled, because the module has no feature gate.

`src/enc/lzma2_writer_mt.rs`, `src/xz/writer_mt.rs` and
`src/lzip/writer_mt.rs` add `set_progress`, an optional shared `AtomicU64`
that the worker threads add to with `Ordering::Relaxed`, on targets with
64-bit atomics. The XZ and lzip writers now feed the encoder 64 KiB at a
time. These modules are compiled only with `encoder`, which Rustleaks does
not select. The rest of the delta is the changelog, a new
`CONTRIBUTING.md`, the package lockfile and tests.

## sha2

Rustleaks uses `sha2` only through the XZ SHA-256 check of `lzma-rust2`, and
in `xtask`. It sets none of the `sha2_backend`, `sha2_256_backend`,
`sha2_512_backend` or `sha2_backend_soft` configuration flags. So on the
eight targets the crate compiles the portable `soft` backend with its
unrolled rounds, and the hardware backends that `cpufeatures` selects at
run time: `x86_sha` and `x86_avx2` on x86-64, `aarch64_sha2` and
`aarch64_sha3` on AArch64. The RISC-V, LoongArch, wasm32 and compact
backends are not compiled. The manifest changes only the version, so the
dependencies (`cfg-if`, `cpufeatures` and `digest`) and features are
unchanged.

Changes to compiled code:

- `consts.rs`: `K32` and `K64` are renamed `SHA256_RK` and `SHA512_RK`, with
  round count constants. The numbers of every table are unchanged.
- `sha256.rs` and `sha512.rs`: the backend selection now lets
  `sha2_backend` take precedence over `sha2_256_backend` and
  `sha2_512_backend`, and fixes two signatures in branches that only an
  explicit flag selects. The automatic branch that Rustleaks uses is
  unchanged for SHA-256. For SHA-512, the run-time check now requires
  `avx2`, `bmi1` and `bmi2` before it calls the AVX2 backend.
- `sha256/soft` and `sha512/soft`: the unrolled rounds are rewritten with
  one function per round, generic over the round number. The message
  schedule indexes `(R + 14) % 16`, `(R + 9) % 16` and `(R + 1) % 16` equal
  the old `(i - 2) % 16`, `(i - 7) % 16` and `(i - 15) % 16`, and the round
  updates the state in the same order. The calls run rounds 0 to 63 and 0
  to 79 in order, with 16 message loads each. Each round constant is read
  with one unsafe `core::ptr::read` (on x86) or `read_volatile` (on other
  targets) at `RK.as_ptr().add(R)`, after `const { assert!(R < RK.len()) }`,
  so the bound is checked when the crate compiles. 0.11.1 made the same
  reads with an index from a macro and no assertion. Message words are read
  through `as_chunks`, with checked indexes.
- `sha512/x86_avx2.rs`: the two unsafe casts of the message schedule and
  round state arrays to `u64` arrays are removed. The values are taken out
  with `_mm_extract_epi64`, in the same order. The loops of rounds 16 to 79
  are rewritten as one loop over even round numbers; the schedule and
  second-block indexes are the same as before. Every function that the
  backend calls now enables `bmi1` and `bmi2`, and the run-time check above
  tests the same three features, so no function runs on a CPU without the
  features it was compiled for. The remaining unsafe code is the call of
  `compress` and the unaligned load of two round constants through a
  checked slice, as before.
- `sha256/aarch64_sha2.rs` and `sha512/aarch64_sha3.rs`: each 16-byte block
  load now goes through `as_chunks::<16>()`, and the byte swap is compiled
  only for little-endian targets, which fixes big-endian AArch64. The
  eight targets are little-endian, so the result there is unchanged. The
  `assert!` on the empty tail holds for every fixed-size block. The loads
  read 16 bytes from a 16-byte chunk.
- `sha256/x86_sha.rs`: only the constant name changes.

Rustleaks does not call SHA-512, but the code is compiled. The RISC-V
backends are rewritten with inline assembly, behind the opt-in flags and
the `zknh` target feature; they are not compiled for the eight targets.

## brotli-decompressor

Rustleaks selects `std`, so `alloc-stdlib` follows, and does not select
`unsafe` or `ffi-api`. The crate root keeps `forbid(unsafe_code)`. Rustleaks
uses only the streaming `Decompressor` reader, and attaches no dictionary.

- `src/decode.rs`, ring buffer: when a growing ring buffer would reach half
  of the window, it grows to the whole window at once. This applies only
  without a size hint, before the last metablock, and after the first
  allocation. The window still bounds the size, so the largest buffer of a
  stream is unchanged. A stream whose output passes a quarter of the window
  can now hold the whole window sooner.
- `src/decode.rs`, block counters: the counters of the literal, command and
  distance categories go down only when the category has more than one
  block type. Before, a category with one block type counted down from
  2^24 and failed when it reached zero, so a valid stream with more than
  2^24 commands that write nothing failed. Such a command copies a
  dictionary word through a transform that leaves no bytes, which needs a
  word of at most 9 bytes and a dictionary address of at least 1,024. The
  codes that read no extra bits are the short codes, which repeat a recent
  backward distance or change it by at most 3, and the direct codes, which
  give distances of at most 120. Neither reaches such an address, so each
  such command reads explicit distance extra bits from the input. The
  upstream test uses 15 bits for each. The decoding work is still bounded by the compressed input, which
  the archive limits bound. 6.3.2 also allowed this work across several
  metablocks, each of which must write at least one byte.
- `src/decode.rs`, compound dictionary: a copy that starts in an attached
  dictionary can continue into the decoded output. A start address past the
  dictionary is rejected, and a copy whose distance is larger than the ring
  buffer still fails. The copy loop also stops at the last chunk. This path
  is entered only for a distance inside an attached dictionary, so it is not
  reached without one.
- `src/lib.rs`: the one-shot decoders gain internal variants that take
  decoder parameters. On targets without `std`, the size estimate of
  `brotli_decode` is computed in `u64`. Rustleaks does not use the one-shot
  decoders.
- `src/state.rs`: a new decoder starts with the error code
  `BROTLI_DECODER_NO_ERROR` instead of `BROTLI_DECODER_SUCCESS`. Only the
  error reporting functions read this field. `BrotliDecoderErrorStr` slices
  off a leading `_` that every name now has, so it returns the same text as
  before, apart from the corrected `ERROR_FORMAT_CL_SPACE`.
- `src/version.rs`: the version constant is updated and marked as possibly
  unused.
- `src/ffi/mod.rs`: one-shot C functions with parameters, a check that
  rejects overlapping input and output buffers, null output with zero
  length, and C error names. The module is compiled only with `ffi-api`.

## rawzip

The crate root keeps `forbid(unsafe_code)`, and the crate has no
dependency. The manifest marks the examples and the integration test as
needing `std`, and drops the development dependency `filetime`. Rustleaks
opens archives with `ZipArchive::from_slice`, which it turns into a reader
archive, and `ZipArchive::from_file`. It iterates the central directory
with `entries` and `next_entry`, and reads members with `get_entry` and
`reader`.

- `src/locator.rs`: the end of central directory search splits the input
  with `split_at` at positions that it measures inside the slice, and the
  new word-at-a-time search reads each word through `get` and
  `first_chunk`, so it has no panic path. The index arithmetic stays
  positive for every block and word size. Upstream compares the search
  with `windows().rposition()` at every offset of inputs up to 320 bytes.
  `locate_in_slice_with_end` is new; Rustleaks does not call it.
- Zip64 prelude: when the declared zip64 record offset does not start with
  the zip64 signature, the locator also tries the record that ends right
  before the zip64 locator, as CPython's `zipfile` does. It accepts that
  record only if it agrees with the classic record and the central
  directory ends at the declared offset. The difference becomes the base
  offset, which is added to member offsets with `checked_add`, as for the
  classic prelude case, which applies only to archives without zip64. The
  adjusted directory start is at or before the zip64 record. So a zip64
  archive with data put in front of it, such as a script, now opens. When
  its name gives the ZIP format, Rustleaks searches it for a ZIP, and now
  scans its members instead of its bytes. The reader locator in
  `src/locator/reader.rs`
  does the same with its buffer, at a fixed 76 bytes before the end of
  central directory record, and checks that distance against the bytes it
  holds.
- `src/reader_at.rs`: `read_exact_at` and `read_at_least_at` call `read_at`
  again after an `Interrupted` error, as `std::io::Read::read_exact` does.
  The wrapper types forward `read_exact_at`, and `MutexReader` reads with
  one lock. Rustleaks uses `FileReader` through `from_file`.
- `src/archive.rs` and `src/archive/reader.rs`: slice paths use checked
  conversions and ranges instead of indexing. `entries_from` and
  `next_offset` are new; `entries` uses `entries_from` with the directory
  start, which the locator keeps at or before the end of the directory.
  After an error, the iterator points at the start of the failed record.
  Rustleaks stops at the first iteration error, as before.
- `src/extra_fields.rs`: `WINDOWS_NT_SECURITY_DESCRIPTOR` is corrected from
  `0x4653` to `0x4453`. Rustleaks does not read extra fields.
- `src/writer.rs`: each entry records where its name and comment start, so
  a failed or unfinished entry no longer moves the names of later entries.
  Rustleaks does not write ZIP archives.
- `assets/zip64-prelude.pyz`, a new test archive with a script in front of
  it, is executable. It is not compiled or run by Rustleaks.

## compcol

`compcol` is not audited. The standing cargo-vet exemption covers it, and
the version change reopens that decision, as
[Exemptions](../dev/security-checks.md#exemptions) says. The maintainer
approved on 2026-12-07 to move the exemption from 0.8.0 to 0.8.1 with the
same scope.

With `alloc` and `rar2`, the crate compiles `error`, `traits`, `limit`, `vec`
and `rar2`. `src/lib.rs` is byte-identical to 0.8.0. The 13 changed source
files are in the `bcj`, `embed`, `lha`, `lzah`, `lzx`, `ppmd` and `rar3`
modules, which the `bcj`, `embed`, `lha`, `lzah`, `lzx` or `amiga_lzx`,
`ppmd` and `rar3` features gate. `rar2` turns on only `alloc`. So every file
that Rustleaks compiles is byte-identical to 0.8.0, apart from the version
in the manifest. The changed files add no `unsafe`, and the library root
keeps `forbid(unsafe_code)`. The upstream changelog lists input streaming
for LHA and RAR3, a PPMd model size cap for RAR3 and a fix that rejects LZX
matches before the start of the stream.

The selected graph still has no normal dependency, build script, native
code, `links` key or target-specific edge. The archive keeps only the MIT
`LICENSE`, byte-identical to 0.8.0, so the bzip2 notice issue in the
[0.7.8 review](compcol-0.7.8.md#license-scope) is unchanged. Nothing in the
delta shows that the 32-bit concern in an unselected codec is gone.

The exemption therefore moves to 0.8.1 with the same scope: exactly `alloc`
and `rar2`, the eight maintained 64-bit targets, outside the core graph,
and no redistribution of unselected codec sources. `COMPCOL_EXEMPTION_VERSION`
and `COMPCOL_EXEMPTION_SHA256` in `crates/xtask/src/security.rs` name 0.8.1
and its archive checksum. Reopen it under the same conditions.

## Validation boundary

`cargo vet --locked` passes with these records and the moved exemption.
The cargo-geiger package list in `crates/xtask/src/security.rs` names
`brotli-decompressor@6.4.2`, `lzma-rust2@0.26.0`, `sha2@0.11.3` and
`toml_parser@1.1.7+spec-1.1.0`, and `just security` matched the inventory
against it. The archive tests of `rustleaks-sources`, `rustleaks-sevenz` and
`rustleaks-rar-codec` pass with the new versions. Source review does not
replace the format, build, lint, test, package, advisory or target checks
for the integrated change.
