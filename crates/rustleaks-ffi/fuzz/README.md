# `rustleaks-ffi` fuzz targets

This page is for contributors. This folder is a standalone `cargo-fuzz`
package for the C ABI crate. It is not part of the root workspace or its
lockfile.

## Targets

| Target | What it covers | Input limit | Seeds |
| --- | --- | --- | --- |
| `exports` | Every exported C function, called with valid pointers and arbitrary configuration, option keys and values, rule IDs, scan arguments, cancel handles and scanned bytes | 8 KiB | `seeds/exports/` |
| `node_options` | The option slots of the Node module: engine options and scan arguments as doubles, including `NaN`, the infinities, negative, fractional and huge values, wrong slot counts, long paths and the time left | 4 KiB | `seeds/node_options/` |
| `node_pack` | The result packer of the Node module: findings, usage and termination chosen by the input, packed with and without a result limit, and every field read back | 8 KiB | `seeds/node_pack/` |

Each target has a dictionary of the same name in `dictionaries/`.

### `exports`

The target runs `rustleaks_ffi::harness::exercise`, a safe Rust client of
the C ABI. The input starts with a two-byte configuration length and the
configuration, then up to seven option calls, a path and the scan argument
fields. Next comes a choice of no cancel handle, a fresh one or one that is
already set, and then the scanned bytes. Each run also reads the ABI
number, the version, the rules, the worker count and the input limit. The
target never loads the built-in rules, so each run stays short. It checks
that every call returns a known status, that every range in a finding lies
inside the input, and that the match text equals the input bytes at the
match range when nothing is redacted.
`//crates/rustleaks-ffi:exports_fuzz_test` replays the seeds and short
generated inputs in the normal tests.

### `node_options` and `node_pack`

These targets run the safe Rust parts of the Node module through
`rustleaks_ffi::node::harness`. That module builds without the `node`
feature, so neither target needs Node or the Node-API glue.

`node_options` reads a slot count, the engine option slots, a control byte,
a path length, the scan option slots and the time left. Each slot is a kind
byte and a value byte, which give `NaN`, an infinity, -0, a small whole
number, a fraction, a negative number, a value near 2^53 or 256, or raw
bits. The target passes them to `engine_settings` and `scan_request` and
checks the result against the slot rules in `src/node/options.rs`. A valid
list sets exactly the options and override bits that it names. An invalid
one fails with an invalid-argument error that names the first invalid slot.

`node_pack` builds a status and up to 31 findings from the input, with
strings from a small pool, lines that share or copy two common lines, and
locations, ranges and entropy chosen by the input. It packs them with no
limit, the exact size, one byte less, a larger limit or an arbitrary one,
and reads the buffer back with the layout reader in the harness, which
checks every count, offset and length. A complete result must be exactly
the size that the layout gives, with every field equal to its finding. A
result over the limit, or an incomplete scan, must be only the header in a
buffer of the header's size. In the large mode the findings alternate
between two shared 1 MiB lines, so the packed size passes 2,048 MiB while
the input stays small. A packer that allocated the result before it checked
the limit would pass the 2,048 MiB RSS and allocation limit of a campaign
and fail it.

`//crates/rustleaks-ffi:node_fuzz_test` replays the seeds of both targets
and short generated inputs in the normal tests.

The deep profile allows 64 KiB inputs for every target.

## Running

To run only this crate's targets, from the repository root:

```sh
just fuzz run --targets exports,node_options,node_pack --output /private/tmp/rustleaks-ffi-fuzz-run
```

Run campaigns only with `just fuzz`, never with `cargo fuzz` directly.
[Fuzzing](../../../docs/dev/security-checks.md#fuzzing) owns the rules for
the output folder and crash data, and describes replay, minimizing and
corpus promotion. `just fuzz-build` and `just fuzz-smoke` cover every fuzz
target. For inputs above these limits, see the [larger structured
tests](../../../docs/dev/security-checks.md#larger-structured-tests).
