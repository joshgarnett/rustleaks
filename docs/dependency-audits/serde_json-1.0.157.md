# serde_json 1.0.157 dependency review

Review date: 2026-12-07. Reviewer: Claude Code. Baseline: the
[1.0.151 audit](core-serde-json-batch-11.md) and the
[1.0.151 to 1.0.154 delta review](maintenance-2026-11.md).

## Evidence and scope

The registry archives for `serde_json` 1.0.154 and 1.0.157 were downloaded
from crates.io and matched against their Cargo checksums before review:

| Archive | SHA-256 |
| --- | --- |
| `serde_json-1.0.154.crate` | `e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6` |
| `serde_json-1.0.157.crate` | `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc` |

The new archive is 160,492 bytes. Its 91 members are regular files with
mode `0644`. Its VCS record names upstream commit
`fb0e0849a5f39efdf2847519d762fd130ec9f290`, and the upstream tag `v1.0.157`
points to that commit. Of the 91 members, 87 match the upstream tree at
that tag byte for byte, and `Cargo.toml.orig` matches the upstream
`Cargo.toml`. The other three are the files that Cargo writes: the
normalized `Cargo.toml`, `Cargo.lock` and `.cargo_vcs_info.json`. This
shows source identity, not signed provenance.

The review covered every file that differs between the two archives: the
build script, seven files under `src/` (256 lines added, 34 removed), both
manifests, the package lockfile, the VCS record and two test files, one of
them new. It also covered the Rustleaks call sites. It does not repeat a
review of unchanged source, and it does not claim execution of the upstream
test suites.

A fresh query of the configured cargo-vet peers on the review date found no
audit of 1.0.157. Three peers trust the publisher as a whole, which the
Rustleaks policy does not accept.

No dependency, feature, `links` declaration, native code or proc macro is
added. The only manifest changes are the version and a higher floor for the
development dependency `trybuild`. Both license files are byte-identical to
1.0.154, and the license is still `MIT OR Apache-2.0`. The crate still
declares Rust 1.71. Rustleaks selects only the `default` and `std` features
in the root lockfile, the four fuzz lockfiles and the Bazel lock, and keeps
its `serde_json = "1"` requirement.

## RustSec advisories

RustSec published two advisories against earlier versions, both dated
2026-12-06 and both fixed in 1.0.157:

- RUSTSEC-2026-0649: a `RawValue` deserialized from a
  `Map<String, Value>` was not checked to be one JSON value.
- RUSTSEC-2026-0650: an input with nested `$serde_json::private::RawValue`
  keys made the `Value` parser start a new parser for each level, so the
  depth limit of 128 did not hold and the stack could overflow.

In 1.0.154, every branch that reads the `RawValue` key, in `de.rs`,
`value/de.rs`, `ser.rs`, `value/ser.rs` and `raw.rs`, is compiled only with
the `raw_value` feature. Without it, the key is an ordinary map key and the
`RawValue` type does not exist. Rustleaks does not select `raw_value` in any
lockfile, so neither advisory applied to the locked graph. The only
production parse of untrusted JSON is `Baseline::from_go_json` in
`rustleaks-core`, which reads into a private typed visitor and uses neither
`Value` nor `RawValue`.

## Changes that selected code reaches

- `build.rs` now writes two files into Cargo's `OUT_DIR`: `private.rs` and
  `private_test.rs`. Each is a fixed string in which `$$` is replaced by
  `CARGO_PKG_VERSION_PATCH`. `lib.rs` includes `private.rs`, which declares
  the hidden public module `serde_json::__private157`. The module
  re-exports a new private module that is empty unless
  `arbitrary_precision` is selected. `private_test.rs` is included only by
  the packaged test `tests/test.rs`. The build script reads only variables
  that Cargo sets (`OUT_DIR`, `CARGO_PKG_VERSION_PATCH`,
  `CARGO_CFG_TARGET_ARCH` and `CARGO_CFG_TARGET_POINTER_WIDTH`). It writes
  nothing outside `OUT_DIR`, starts no process and opens no network
  connection. This replaces the statement in the 1.0.151 audit that the
  package has no generated Rust source.
- `Display` for `Value` in `value/mod.rs` now collects the serializer's
  writes in a 128-byte array on the stack. It passes the array on when the
  next write does not fit and at the end, and it passes a write of more
  than 128 bytes on directly. The one unsafe conversion of this file,
  `str::from_utf8_unchecked`, moved into a helper that both paths call. Its
  condition is the same as before: each write of the serializer is valid
  UTF-8. A write is copied into the array whole, or it is passed on alone
  after the array is emptied, so the array always holds complete writes and
  their concatenation is valid UTF-8. The copy uses checked slice indexes,
  and the length never exceeds 128. `ser.rs` is unchanged. In Rustleaks,
  only tests and the unpublished tools `xtask` and `rustleaks-eval` use
  `Value`.
- `Deserializer::ignore_value` loses one match arm that popped the scratch
  stack when a scalar had no enclosing array or object. That happens only
  for the first value, when the stack was just cleared, so the arm could
  never return a frame. Behavior is unchanged. The Rustleaks baseline
  visitor reaches this function when it skips an unknown field.
- `MapKey::deserialize_bool` now looks at the first byte of the key without
  consuming it. Before, a key that was not `true` or `false` lost its first
  byte before the string was parsed, so the error text could start in the
  middle of a UTF-8 character. The baseline visitor reads every map key as
  a `String`, and no first-party code has a map with a `bool` key, so
  Rustleaks does not reach this function.
- `parse_whitespace` is now visible in the crate. The `html_root_url`
  attribute names the new version.

## Changes outside the selected features

- `raw_value`: `RawValue::from_borrowed` and `from_owned` now return an
  error unless the text has no leading or trailing whitespace and is one
  JSON value. The check is the new `Deserializer::ignore_raw_value`, a copy
  of `ignore_value` that also rejects an object whose first key is the
  `RawValue` key, also when the key is written with `\u` escapes
  (`StrRead::starts_with_ascii_token`). It uses the scratch stack, not
  recursion, and checked slice access. The three `mem::transmute`
  conversions between `str` and `RawValue` are unchanged lines. Two of them
  are now in functions named `from_already_validated_borrowed` and
  `from_already_validated_owned`, which are called only with a checked
  value, a constant, a copy of an existing `RawValue`, or from the unsafe
  constructor `from_string_unchecked`. Two error codes are added.
- `arbitrary_precision`: `Number::from_string_unchecked` moves from a hidden
  inherent method to the hidden trait `NumberTestingExt`. A number is passed
  to `visit_f64` only when the text that `zmij` writes for the float equals
  the stored text; a second comparison with `f64::to_string` is removed.

The packaged tests add regression cases for the two advisories, the `bool`
key, the buffered `Display` and number precision. The package lockfile
names newer versions of some packages. Cargo does not use it for Rustleaks
builds, which keep `itoa 1.0.18`, `memchr 2.8.3`, `serde_core 1.0.229` and
`zmij 1.0.23`.

## Validation boundary

`cargo vet --locked` passes with the delta record. The cargo-geiger package
list in `crates/xtask/src/security.rs` now names `serde_json@1.0.157`, and
`just security` matched the inventory against it. In the same run,
`cargo deny` and `cargo audit` reported no advisory for the root lockfile.
`cargo audit` also reported none for the four fuzz lockfiles. `just ci` ran
the new build script under Bazel and compiled the included file. Source
review does not replace the format, build, lint, test, package, advisory or
target checks for the integrated change.
