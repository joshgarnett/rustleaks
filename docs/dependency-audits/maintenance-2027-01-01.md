# Dependency maintenance review, 2027-01-01

Review date: 2027-01-01. Reviewer: Claude Code.

This note holds delta audits of `thiserror`, `thiserror-impl`, `memchr`,
`lzma-rust2`, `rustix`, `tar`, `flate2` and `libc`. Each delta builds on the
audit of the older version that the [index](README.md) lists. The standing
`compcol` exemption stays at 0.8.1 and is not reopened.

## Evidence and scope

The registry archives of the old and new versions were downloaded from
crates.io and matched against the checksums in the lockfiles before review:

| Archive | SHA-256 |
| --- | --- |
| `thiserror-2.0.21.crate` | `09e52cb86a36cede5cb101bf8908837b3e4c6e5e59fe7fd85c23fb56200d189e` |
| `thiserror-2.0.27.crate` | `ea02127266918ef4da7ab8c4599b7fbd21e7bc6627fc2454b9834b3a17cfb7c6` |
| `thiserror-impl-2.0.21.crate` | `fe5197923287db20a58125f0bc85c062f7f2c892de97b18c356f9efb14b28524` |
| `thiserror-impl-2.0.27.crate` | `8affb847cf9e2042115052c2c7103652ebffd3a83225849e2434b0266e7a0e1f` |
| `memchr-2.8.3.crate` | `cf8baf1c55e62ffcace7a9f06f4bd9cd3f0c4beb022d3b367256b91b87513d98` |
| `memchr-2.8.4.crate` | `4566d79b1fa17cb1520b5ec00f8d8865b2121b8e2e27a6ebbac504f45d86eb36` |
| `lzma-rust2-0.26.0.crate` | `4c7861572250348d13073a9035c6a83f3e583ec9a76a65ce92f338fe1107d8f5` |
| `lzma-rust2-0.27.0.crate` | `20067898f0c218545f6e00c366a15d9e266ef4214de13dd68923f4d57a62ce9f` |
| `rustix-1.1.6.crate` | `e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa` |
| `rustix-1.1.7.crate` | `78fc28619c8989d5a51b5e9d2aa50debdfbb0ede0659b117f31a1bf800072f51` |
| `tar-0.4.46.crate` | `3f6221d9a6003c78398e3b239969f352578258df48c8eb051caadae0015bc840` |
| `tar-0.4.47.crate` | `371538b942cd836601a670383ddda29bd103594ebfeec5b0aa66e3de8365287c` |
| `flate2-1.1.11.crate` | `626d4928326b646e70f65ed36fc7cf9f206bdb68a0019ee7c6b4709da4e084c4` |
| `flate2-1.2.0.crate` | `975a0ab832310b6b56696e262b2e54af2f39ef6bdf51a5b82a2f559d5e3986c7` |
| `libc-0.2.191.crate` | `65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a` |
| `libc-0.2.192.crate` | `8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308` |

The crates.io index lists none of the new versions, and none of the skipped
`thiserror` 2.0.22 to 2.0.26 and `lzma-rust2` 0.26.1 versions, as yanked.

Every member of each new archive is a regular file. The VCS record of each
new archive names the commit that the upstream release tag points to. Each
archive matches the upstream tree at that tag byte for byte, apart from the
files that Cargo writes (the normalized `Cargo.toml`, `Cargo.lock` and
`.cargo_vcs_info.json`), and each `Cargo.toml.orig` matches the upstream
`Cargo.toml`. This shows source identity, not signed provenance.

| Package | Tag | Commit | Members | Same as the tag |
| --- | --- | --- | ---: | ---: |
| `thiserror` 2.0.27 | `2.0.27` | `563313521c16fdc56ace4165939971896474100d` | 107 | 103 |
| `thiserror-impl` 2.0.27 | `2.0.27`, folder `impl` | `563313521c16fdc56ace4165939971896474100d` | 17 | 13 |
| `memchr` 2.8.4 | `2.8.4` | `9a179612d1a534ccd33546b9b21b44cc4ab3dfa6` | 59 | 55 |
| `lzma-rust2` 0.27.0 | `v0.27.0` | `c573964a5cb31f9414a97ccacf21915932969fe4` | 99 | 95 |
| `rustix` 1.1.7 | `v1.1.7` | `643f13e6173ddcc439a5cd732c09088be1d1915a` | 332 | 328 |
| `tar` 0.4.47 | `v0.4.47` | `345f692523563e3c57f204b936aa97c75320b610` | 37 | 33 |
| `flate2` 1.2.0 | `v1.2.0` | `276a1738d93312383925dcd51b61f09aa1e15c94` | 71 | 67 |
| `libc` 0.2.192 | `0.2.192` | `898887761a5cc756e40aedf055397feb7a77adce` | 477 | 473 |

In the `thiserror` tag, `impl/LICENSE-APACHE` and `impl/LICENSE-MIT` are
symbolic links to the license files at the repository root. The
`thiserror-impl` archive holds those root files as regular files, byte for
byte, and they are counted as matching.

The review covered every file that differs between the old and new
archives: production Rust, build scripts, manifests, licenses and
changelogs, and the packaged tests, benchmarks and other files for their
role. It also covered the Rustleaks call sites. It does not repeat a review
of unchanged source, and it does not claim execution of the upstream test
suites.

The audit files of the five configured cargo-vet peers, downloaded on the
review date, hold no audit of any of the eight new versions. Bytecode
Alliance, ISRG and Mozilla trust the publishers of some of these crates as
a whole, which the Rustleaks policy does not accept.

No build script, `links` key or native code is added, and no proc macro
other than `thiserror-impl`. `thiserror`, `rustix` and `libc` keep their
build scripts. The `thiserror` and `rustix` build scripts are unchanged, and
the `libc` build script only adds `qtee` to the `target_os` values that it
declares for `check-cfg`. Every license file is byte-identical to the old
version, and the declared licenses are unchanged. The declared Rust versions
are unchanged, apart from `tar`, which moves from 1.63 to 1.65 for `let`
`else`: `thiserror` and `thiserror-impl` 1.77, `memchr` 1.61, `lzma-rust2`
1.85, `rustix` and `libc` 1.65, and `flate2` 1.67.0.

Dependency changes:

- `thiserror-impl` adds a normal dependency on `unicode-ident` 1. The graph
  already locks `unicode-ident` 1.0.27, which the
  [2026-11 review](maintenance-2026-11.md) covers.
- `flate2` adds the optional `sirocco` dependency behind a new `sirocco`
  feature, and a development dependency on `miniz_oxide`. Rustleaks does not
  select the feature, and no lockfile holds `sirocco`.
- `rustix` raises its `libc` floor to 0.2.192 and widens its `windows-sys`
  range to below 0.102. The lockfile keeps `windows-sys` 0.61.2.

Rustleaks compiles these features, in the all-features Cargo graph and in
the Bazel lock:

| Package | Features | Use in Rustleaks |
| --- | --- | --- |
| `thiserror` | `default`, `std` | `derive(Error)` in `rustleaks-core` and `rustleaks-report` |
| `thiserror-impl` | None | The derive macro behind `thiserror` |
| `memchr` | `alloc`, `default`, `std` | `memchr`, `memrchr`, their iterators and `memmem::find` in `rustleaks-core` and `rustleaks-sources`, and through `aho-corasick` and `regex-automata` |
| `lzma-rust2` | `lzip`, `sha2`, `std`, `xz` | `XzReader`, `LzipStream`, and `LzmaReader`, `Lzma2Reader` and the BCJ, BCJ2 and delta filters for 7z |
| `rustix` | `alloc`, `default`, `fs`, `process`, `std` | Through `xattr` under `tar` in `xtask`, and `Pid::from_raw`, `waitpid` and `Errno::CHILD` in Unix tests of `rustleaks-sources` and `xtask` |
| `tar` | `default`, `xattr` | `xtask` only: reads, writes and unpacks release and package archives |
| `flate2` | `any_impl`, `miniz_oxide` | `xtask` only: gzip and DEFLATE for release archives and binding packages |
| `libc` | `default`, `std` | No direct use; through `cpufeatures` under `sha2`, and through `errno`, `filetime`, `rustix`, `tar` and `xattr` |

The root lockfile locks all eight new versions. The `rustleaks-sources` fuzz
lockfile moves `lzma-rust2` to 0.27.0. It and the other three fuzz lockfiles
keep `libc` 0.2.191, `memchr` 2.8.3, and `thiserror` and `thiserror-impl`
2.0.21, which earlier audits cover. No fuzz lockfile locks `rustix`, `tar`
or `flate2`.

## Reviewed deltas

| Package | Versions | Production source | Result |
| --- | --- | --- | --- |
| `thiserror` | 2.0.21 to 2.0.27 | 1 file, 2 lines added, 2 removed | Documentation only; the `thiserror-impl` pin moves to 2.0.27 |
| `thiserror-impl` | 2.0.21 to 2.0.27 | 2 files, 33 lines added, 11 removed | Format string parsing accepts Unicode identifiers, whitespace, a `}` fill and range expressions; unchanged output for the Rustleaks error messages |
| `memchr` | 2.8.3 to 2.8.4 | 6 files, 82 lines added, 47 removed | Vector trait split into `Vector` and `CmpEq`; the same intrinsics run on the eight targets |
| `lzma-rust2` | 0.26.0 to 0.27.0 | 5 files, 315 lines added, 76 removed | Encoder-only: cancellation for the multithreaded XZ and lzip writers and a literal price fix; no decoder change |
| `rustix` | 1.1.6 to 1.1.7 | 39 files, 338 lines added, 327 removed, and a renamed module | Zeroed `stat` buffers, a `statvfs` field fix, Apple `mknodat`, a checked `Errno` range and fixes in unselected modules |
| `tar` | 0.4.46 to 0.4.47 | 6 files, 162 lines added, 84 removed | Signed header checksums accepted, a misplaced PAX global header rejected, `..` checked in long names, sparse detection and directory mtime fixes |
| `flate2` | 1.1.11 to 1.2.0 | 8 files, 996 lines added, 11 removed | State reuse APIs and an opt-in `sirocco` backend; unchanged behavior with `miniz_oxide` |
| `libc` | 0.2.191 to 0.2.192 | 83 files, 1,769 lines added, 510 removed | ABI additions and corrected layouts, mostly for other targets; no change to an item that the Rustleaks graph uses |

## thiserror and thiserror-impl

`thiserror` 2.0.27 changes one documentation comment in `src/lib.rs`, the
same comment in `README.md`, the documentation URL, and the exact
`thiserror-impl` version. Its build script and `build/probe.rs` are
unchanged. The rest of the delta is tests and the expected compiler output
of the UI tests.

`thiserror-impl` is the proc macro. It runs in the compiler, reads only the
token stream it is given, and has no file, network, process or environment
access, before and after. The delta is safe Rust, and no line of it has
`unsafe`.

- `src/fmt.rs`, `expand_shorthand`: an argument name in an `#[error]` string
  may now start with any Unicode `XID_Start` character or `_`, and
  `take_ident` reads `XID_Continue` characters, through `unicode-ident`.
  Before, both accepted only ASCII letters, digits and `_`. The byte index
  that `find` returns is a character boundary, so `split_at` cannot panic.
- `src/fmt.rs`, format spec: a `}` is allowed as the fill character when the
  spec starts with `:}` and an alignment character follows. The checks before
  each slice read ASCII bytes, so the slice ends on a character boundary.
  Whitespace after the argument and at the end of the spec is trimmed before
  the last character picks the trait bound. A placeholder that is not an
  argument reference, such as `{span.line}`, is left for `rustc` to report,
  without an inferred bound.
- `src/attr.rs`: the parser of the expression arguments after the format
  string accepts a `..` range and treats `:` as the start of a new expression.

These change only which bounds the macro infers and which source it accepts.
Every placeholder in the `#[error]` attributes of `rustleaks-core` and
`rustleaks-report` is `{}`, `{0}` or an ASCII field name without a spec or
whitespace, so the generated code for Rustleaks is the same as before.

## memchr

`memchr` 2.8.4 splits the internal `Vector` trait. The comparison result is
now the associated type `Vector::Eq`, which implements a new `CmpEq` trait
with `movemask`, `and`, `or` and the mask type. Every implementation on the
compiled targets sets `Eq` to the vector type itself: `__m128i` for SSE2,
`__m256i` for AVX2 and `uint8x16_t` for NEON. The `cmpeq` and `movemask`
bodies call the same intrinsics as before, `_mm_cmpeq_epi8`,
`_mm256_cmpeq_epi8`, `vceqq_u8`, `_mm_movemask_epi8` and
`_mm256_movemask_epi8`, and the NEON mask code is unchanged. The generic
`memchr` and packed pair searchers change only the paths to the mask type.
The 8 changed lines with `unsafe` are moved trait method signatures; no new
unsafe operation is added, and the pointer arithmetic of the searchers is
unchanged.

`src/arch/x86_64/mod.rs` now compiles the `avx2` and `sse2` modules only
when the target has SSE2. The x86-64 Rustleaks targets have SSE2 in their
baseline, so the same modules and run-time AVX2 dispatch are compiled. The
other changes replace `core::u8::MAX` and `core::u32::MAX` with `u8::MAX`
and `u32::MAX`.

## lzma-rust2

0.27.0 is semver-incompatible with 0.26.0. The maintainer approved the update
on 2027-01-01. It includes 0.26.1. No decoder file
changes, and no public item that Rustleaks calls changes.

Rustleaks selects `std`, `xz` and `lzip`, and `sha2` follows from `xz`. It
does not select `encoder` or `optimization`, so the crate root keeps
`forbid(unsafe_code)`. No line of the delta has `unsafe`.

- `src/lib.rs`: a new private function, `should_continue`, reads the pool
  shutdown flag and an optional cancellation flag. It is compiled with
  `std`, but only the encoder writers call it.
- `src/xz/writer_mt.rs` and `src/lzip/writer_mt.rs`: `set_cancellation`
  sets a shared flag before input is written. The worker body moves into
  `encode_work_unit`, which checks the flags before each 64 KiB chunk and
  before `finish`, and the XZ worker now computes its checksum chunk by
  chunk. A stop returns early, and a cancellation returns
  `EncoderCancelled`. `src/enc/lzma2_writer_mt.rs` uses the shared function.
  These modules compile only with `encoder`.
- `src/enc/encoder_normal.rs` (0.26.1): the literal after a match is priced
  against the byte at the match distance, instead of the byte before the
  current position. This changes compressed output size only, and compiles
  only with `encoder`.

The rest of the delta is the changelog, the package lockfile and tests.

## rustix

Rustleaks selects `std`, `alloc`, `fs` and `process`. On the Linux targets
`rustix` uses its `linux_raw` backend, and on macOS its `libc` backend. It
reaches no shipped Rustleaks binary: `xattr` uses it under `tar`, which only
`xtask` depends on, and the other users are Unix tests. The manifest changes
are the version floors listed above. `src/runtime_448b8ad740e2a26f.rs` is
renamed `src/runtime_5edd8d90a46b646a.rs` with the same content; it compiles
only with `runtime`, which Rustleaks does not select.

Changes in compiled modules:

- `libc` backend `fs`: `stat`, `lstat`, `fstat`, `fstatat`, `statfs`,
  `statvfs`, `fstatfs`, `fstatvfs`, `statx` and the 32-bit fallbacks start
  from a zeroed `MaybeUninit` instead of an uninitialized one before
  `assume_init`. `libc_statvfs_to_statvfs` copies `f_favail` from `f_favail`
  instead of `f_ffree`.
- `mknodat` and `mkfifoat` are now available on Apple targets. The `libc`
  backend looks `mknodat` up with the crate's existing `weak!` macro and
  returns `NOSYS` when the symbol is missing, as on macOS before 13.0.
- Many `*at` functions, `Dir` and clock functions lose a Redox exclusion.
  This changes only what compiles on Redox.
- `process`: the pidfd functions and `WaitId::PidFd` move from
  `target_os = "linux"` to `linux_kernel`, which adds Android, and
  `PidfdFlags::NONBLOCK` stays Linux-only. A lock record from `F_GETLK` with
  a non-positive `l_pid`, and the FreeBSD reap-kill result with
  `rk_fpid == -1`, now give `None` instead of reaching `Pid::from_raw`.
  `waitpid`, `WaitOptions` and `Pid::from_raw`, which Rustleaks calls, are
  unchanged.
- `io::Errno`: the `linux_raw` `from_raw_os_error` now asserts that the value
  is from 1 to 4095 before it encodes it. Before, it checked only the
  encoded 16-bit value, so an input of 65,536 or more could wrap into the
  accepted range and give a wrong error code. `try_from_raw_os_error` is new
  in both backends, and `from_io_error` uses it. Rustleaks only compares
  against `Errno::CHILD`.

Changes in modules that the selected features do not compile: `thread` now
passes the futex `val2` as an integer instead of a pointer, removes
`FUTEX_FD` and makes `futex::fd` return `NOSYS`, copies the remaining sleep
time only after `EINTR`, and passes `TIMER_ABSTIME` for an absolute
`clock_nanosleep`. `time` panics when `clock_getres` fails instead of
ignoring the error. `mm` reads the `msync` error from `errno`. `net` no
longer indexes past `sun_path` when a Unix socket path fills it. `shm` opens
with `O_NOFOLLOW`. The `libc` backend `param` calls `getauxval` directly on
Linux. `termios` converts some constants with `bitcast!`. `event` asserts
the set length on Windows and WASI before it casts a descriptor set. The
other changed lines with `unsafe` are in these paths, in `Errno` and in the
Apple `mknodat` call, which uses `weak!` as the macOS `linkat`, `unlinkat`
and `renameat` fallbacks already did.

## tar

Only `xtask` depends on `tar`, with default features. It reads release and
package archives with `Archive::entries`, unpacks them with
`Archive::unpack`, and writes deterministic archives with `Header::new_gnu`
and `Builder::append_data`. The crate still has no `unsafe` in the changed
code, and no line of the delta has `unsafe`.

- `src/archive.rs`: a header whose checksum fails as a sum of unsigned bytes
  is also accepted when it matches the sum of signed bytes, as GNU tar,
  libarchive and Python's `tarfile` do. A PAX global header between a
  pending GNU long name, long link or PAX extension and its member is now an
  error, because other readers would give that member a different path and
  size.
- `src/builder.rs`: a path too long for the header is rejected when it has a
  `..` component, before it goes into a GNU long name entry. Sparse file
  detection on Linux, Android and FreeBSD no longer treats a file with
  `st_blocks == 0` as fully sparse unless `SEEK_DATA` finds no data; if
  `SEEK_DATA` is not supported, the file is archived as a regular file.
  Rustleaks does not build archives from files on disk.
- `src/entry.rs`: unpacking a directory now sets its mtime when
  `preserve_mtime` is on, the default. The archive unpacks directories after
  the other entries, so the mtime is not changed again by later writes.
  `filetime` calls allow its deprecation warnings.
- `target_arch = "wasm32"` becomes `target_family = "wasm"` throughout, and
  several `match` blocks become `let` `else`.

The archive adds files that Cargo does not compile: `AGENTS.md`,
`REVIEW.md`, `.claude/CLAUDE.md`, `.cursorrules`, `.gemini/config.yaml`,
`renovate.json`, `.bootc-dev-infra-commit.txt` and three
`devcontainer.json` files. They are contributor and editor configuration,
text only. The manifest drops the `authors` field.

## flate2

Only `xtask` depends on `flate2`, with default features disabled and
`miniz_oxide` selected. The `miniz_oxide` backend file is unchanged.

- `src/zio.rs`, `src/ffi/mod.rs` and `src/mem.rs`: the backend trait gains
  `can_read_without_input`, which defaults to `false`. When it is `true`, the
  read loop drains pending output before it reads more input. The
  `miniz_oxide` backend keeps the default, so the loop reads and consumes
  input exactly as before.
- `src/deflate/bufread.rs` and `src/zlib/bufread.rs`: `new_with_compress`,
  `new_with_decompress` and `into_parts` let a caller reuse a `Compress` or
  `Decompress` state. They move fields and add no `unsafe`. Most of the
  added lines are their documentation and examples.
- `src/ffi/sirocco.rs` (589 lines, one `unsafe` cast of an output slice) and
  the `sirocco` feature add an opt-in pure Rust backend. It compiles only
  when `sirocco` is selected and neither a zlib backend nor `miniz_oxide`
  is, so it is not compiled for Rustleaks.

The rest of the delta is the changelog, a benchmark, tests and the package
lockfile.

## libc

Rustleaks does not call `libc` directly. It compiles `libc` through
`cpufeatures`, which `sha2` uses on AArch64 (`getauxval`, `AT_HWCAP` and
`HWCAP_*` on Linux, `sysctlbyname` on macOS), and through `errno`,
`filetime`, `rustix`, `tar` and `xattr`. No line of the delta touches those
`cpufeatures` items, and `src/windows` is unchanged.

Changes that compile on the eight targets:

- Linux: new declarations for `capget`, `capset` and the `CAP_*` constants,
  the fd-based mount functions in glibc, fs-verity, MMC ioctl,
  `PROCMAP_QUERY` and `PAGEMAP_SCAN` types and constants,
  `SYS_fchmodat2` on AArch64, `_SC_MINSIGSTKSZ` and `icmp6_filter` with its
  `ICMP6_FILTER_*` helpers. The helpers are safe functions that index an
  8-element array with `typ >> 5`, which is at most 7.
- `ELF32_R_INFO` and `ELF64_R_INFO` now compute `(sym << 8) + (t & 0xff)` and
  `(sym << 32).wrapping_add(t)`, fixing an operator precedence error.
  They are plain arithmetic.
- glibc: `CLONE_CLEAR_SIGHAND` and `CLONE_INTO_CGROUP` change from `c_int`,
  which overflowed, to `c_ulonglong`. No crate in the graph uses them, so
  this type change has no effect here.
- Apple: `proc_regioninfo`, `proc_regionwithpathinfo` and
  `PROC_PIDREGIONPATHINFO`. BSD and Apple: `IP_PORTRANGE` and its values,
  and `icmp6_filter` with the BSD bit meaning.
- Unix: `tzset` is declared. The `_PATH_DEFPATH` and `_PATH_BSHELL`
  constants are built with a new `cstr!` macro that appends the NUL byte and
  checks at compile time that the string has no other NUL byte; the
  pointers refer to the same static strings.

The other changes apply to other targets: a new `qtee` target, Hurd
cleanups and removals, Redox, OpenBSD, NetBSD, QNX, NuttX, ESP-IDF, newlib,
Emscripten, illumos, Solaris, Haiku, AIX, Cygwin and Android additions, and
MIPS `cfg` fixes. They are declarations, with small helpers such as
`howmany` on OpenBSD and `SIGEV_PULSE_INIT` on QNX. Declared `extern`
functions add no link dependency unless a crate calls them.

## Validation boundary

`cargo vet --locked` passes with these records. The cargo-geiger package list
in `crates/xtask/src/security.rs` names `lzma-rust2@0.27.0`, `memchr@2.8.4`
and `libc@0.2.192`. This review did not run Bazel, `just security` or the
Rustleaks test suites. Source review does not replace the format, build,
lint, test, package, advisory or target checks for the integrated change.
