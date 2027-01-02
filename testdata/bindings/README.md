# Binding contract cases

This folder holds the cases that every language binding must pass: the Rust
test of the C ABI (`crates/rustleaks-ffi/tests/contract.rs`), and the Go,
Python and Node package tests. Each binding builds an engine and scans as a
case says, and compares the result with the expected error, findings and
redacted texts.

| File | Contents | Read by |
| --- | --- | --- |
| `cases.json` | The cases | `//crates/rustleaks-ffi:contract_test`, `bindings/go/corpus_test.go`, `bindings/python/tests/corpus_test.py` and `bindings/node/tests/corpus_test.cjs` (`//bindings/node:corpus_test`) |
| `configs/*.toml` | Synthetic configurations that cases name | The same tests |

The expected values are written by hand from the documented behavior in
[Line and column numbers](../../docs/user/reports.md#line-and-column-numbers),
[Configuration](../../docs/user/configuration.md) and
[Using rustleaks-core](../../docs/user/library.md). Never copy program
output into them. Every value is synthetic.

## Format

`cases.json` is an object with one key, `cases`, a list of cases. Each case
has:

- `name`: a unique, stable name.
- `engine`: how to build the engine.
  - `config`: a path relative to this folder, or `null` for every built-in
    rule.
  - `rules`: a list of rule IDs to select, or `null` for every rule.
  - `allow_comments` (optional, default `true`), `decode_depth` (optional,
    default 0), `max_input_bytes` (optional, default 10,000,000),
    `max_finding_records` (optional, default 100,000) and `redaction`
    (optional, default 0, the redaction percent): engine options.
  - `ignore_files` (optional): a list of ignore files, each a list of
    segments, in the `.rustleaksignore` format. The engine drops the
    findings whose fingerprints they name.
  - `baseline` (optional): a baseline report as a list of segments. The
    engine drops the findings equal to its entries.
- `scan`: one scan with the engine.
  - `input`: the scanned bytes, as a list of segments.
  - `path` (optional): the path given to the scan, as a string.
- `expect`: the result.
  - `error`: `null`, or the kind of error that building the engine or the
    scan returns: `config`, `rule_selection` or `input_too_large`.
    `budget_exceeded` means that the scan stopped because a budget ran
    out; a binding reports that as its incomplete scan error. A baseline
    that is not a report is a `config` error.
  - `findings`: the findings in order. Empty when `error` is not `null`.
  - `redacted` (optional): a list of `{"percent": N, "text": [...]}`
    entries. For each, the runner masks the findings in the input with the
    redaction helper at `percent` and compares the result with `text`, a
    list of segments. `text` is `null` when the helper must reject the
    percent. Only a case without an error has it. The Rust runner uses
    `rustleaks_core::model::redact_text` over the findings that the C ABI
    returns; the Go, Python and Node runners use `RedactText`,
    `redact_text` and `redactText`. The expected texts follow
    [Redacting or rewriting scanned
    text](../../docs/user/library.md#redacting-or-rewriting-scanned-text),
    so all four helpers give the same result.

A finding has `rule_id`; `secret`, `match` and `line` as lists of segments;
and `start_line`, `end_line`, `start_column` and `end_column`. `line` is
optional, and a runner checks it only when it is present. `last_line` and
`last_column` give the last byte of the match; without them, a runner
expects the end line and end column. `fingerprint` is the fingerprint that
the `rustleaks` command reports: the case's `path` (empty without one), the
rule ID and the start line, joined with `:`. On Windows the fingerprint
has `/` for each `\` of the path, so the case paths hold no `\`. It also has `secret_range`, the `[start, end]` byte offsets of
the secret in the input. It is `null` when the secret has no exact range, as
for decoded text and path-only rules. Every finding of a case has the case's
`path`.

A finding can also have `required`, the list of its required findings in
order, for a rule with `[[rules.required]]`. Each has `rule_id`, `secret`,
`match`, `start_line`, `end_line`, `start_column`, `end_column` and
`secret_range`, and optionally `line`, `last_line` and `last_column`, as a
finding does. A required finding has no fingerprint. Without `required`, the finding has no
required findings, and a runner checks that too. The redaction helpers mask
the secret ranges of the required findings as well.

A segment is a JSON string, which stands for its UTF-8 bytes, or an object
`{"hex": "..."}` with an even number of hex digits, which stands for those
bytes. A list of segments stands for their bytes joined in order. Segments
keep NUL, invalid UTF-8 and line ends exact.

## Changing a case

The CI self-scan runs every built-in rule over this folder. Never write a
value that a rule finds as one literal. Split it across segments, as the
cases with `AKIA` do, so that the file holds no complete key.

A new or changed case follows [Rules for
tests](../../docs/dev/testing.md#rules-for-tests). The binding tests
read the same file, so a change runs in all of them.

The corpus does not hold tags, descriptions, match ranges or entropy. The
reference tests cover those: the Go `TestReferenceFindings`, the Python
`reference_test` and `//bindings/node:reference_test` scan the same inputs
and require the findings that `//crates/rustleaks-eval:binding_reference`
writes from core, in the same order. See
[Platforms](../../docs/dev/testing.md#platforms).
