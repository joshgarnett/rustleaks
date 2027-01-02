# rustleaks for Node.js

This guide is for JavaScript and TypeScript developers who want to scan
text or bytes for secrets inside their own Node.js program. The `rustleaks`
npm package runs the same engine and the same built-in rules as the
`rustleaks` command, in your process, through a native addon written in
Rust. It scans data that you give it; it does not read files, run Git or
write reports. It does not install the `rustleaks` command; [Getting
started](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/getting-started.md) shows how to install that.

Before 1.0, a minor release, such as 0.5.0, can change the package API. A
patch release, such as 0.4.1, does not. Pin the version you install.

## Requirements

- Node.js 24 or later. The package is tested with Node 24 and 26. On an
  older Node, importing the package works and `createEngine()` rejects
  with a `LibraryError`; see [Troubleshooting](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#troubleshooting).
- One of eight systems. npm installs the addon for your system from one
  platform package, an optional dependency of `rustleaks`:

| System | Platform package |
| --- | --- |
| Linux x86_64 or ARM64 with glibc | `@rustleaks/binding-linux-x64-gnu`, `@rustleaks/binding-linux-arm64-gnu` |
| Linux x86_64 or ARM64 with musl, such as Alpine | `@rustleaks/binding-linux-x64-musl`, `@rustleaks/binding-linux-arm64-musl` |
| macOS on Intel or Apple silicon | `@rustleaks/binding-darwin-x64`, `@rustleaks/binding-darwin-arm64` |
| Windows x86_64 or ARM64 | `@rustleaks/binding-win32-x64-msvc`, `@rustleaks/binding-win32-arm64-msvc` |

npm downloads the root and selected platform packages. No install script
downloads or compiles the addon, and `--ignore-scripts` changes nothing.
The package has no other dependencies.

Bun, Deno and Electron are not tested. The package does not refuse them,
but nothing checks that it works there.

## Install

Pin the exact version in your `package.json`:

```sh
npm install --save-exact rustleaks@0.4.0
```

With pnpm or Yarn: `pnpm add rustleaks@0.4.0` or
`yarn add rustleaks@0.4.0`. Only npm is tested.

The npm dist-tag `latest` names the newest stable release. Pre-releases are
published under the dist-tag `next`, so `latest` never moves to a
pre-release:

```sh
npm install rustleaks@next
```

A stable release that is older than the one `latest` names, such as a fix
for an older minor version, is published under the dist-tag
`latest-MAJOR.MINOR`, such as `latest-0.3`. In the same way, a pre-release
that is older than the one `next` names is published under
`next-MAJOR.MINOR`.
Do not install with `--omit=optional`, `--no-optional` or
`--ignore-optional`: those leave the addon out.

To check that a package was built by this repository, see [Verifying
releases](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/verifying-releases.md#npm-tarballs).

## A first scan

`createEngine()` with no options loads every [built-in
rule](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/built-in-rules.md). Building an engine prepares rule matchers and
indexes, so build it once and reuse it for many scans.

```js
import assert from "node:assert/strict";

import { createEngine } from "rustleaks";

// A synthetic key, split so that this file holds no complete key.
const key = "AKIA" + "LALEMEL33243OLIB";

await using engine = await createEngine();
const { findings } = await engine.scanText(`aws_key = "${key}"\n`, { path: "config/app.env" });

const [finding] = findings;
assert.equal(finding.ruleId, "aws-access-token");
assert.equal(finding.secret, key);
assert.equal(finding.startLine, 1);
assert.equal(finding.path, "config/app.env");
console.log(finding); // Shows the rule and the position, not the secret.
```

A scan resolves with `{ findings, usage }`. `findings` is an array in report
order. An empty array means that the whole input was scanned and nothing
was found. A scan that stops early rejects instead; see [Errors](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#errors).
`usage` tells what the scan used, in the units of the
[budgets](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#budgets-timeouts-and-cancellation).

`await using` closes the engine at the end of the block. Without it, call
`await engine.close()` in a `finally` block.

The package is CommonJS, so `require` works too, and `import` gets every
export by name:

```js
const { createEngine } = require("rustleaks");

async function main() {
  const engine = await createEngine();
  try {
    const { findings } = await engine.scanBytes(Buffer.from("nothing to see\n"));
    console.log(findings.length);
  } finally {
    await engine.close();
  }
}

main();
```

## Scanning files and folders

The package scans text and bytes, so your program reads the files. Read
them as bytes, pass the file name as `path`, so that path rules and path
allowlists apply, and scan several files at once, because scans run on
Node's thread pool.

```js
import { mkdtemp, open, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createEngine } from "rustleaks";

/** The findings of one file, or undefined when it is too large. */
async function scanFile(engine, path) {
  const file = await open(path, "r");
  try {
    if ((await file.stat()).size > engine.maxInputBytes) {
      return undefined;
    }
    const data = await file.readFile();
    return (await engine.scanBytes(data, { path, timeoutMs: 30_000 })).findings;
  } finally {
    await file.close();
  }
}

const folder = await mkdtemp(join(tmpdir(), "scan-"));
await writeFile(join(folder, "app.env"), `aws_key = "${"AKIA" + "LALEMEL33243OLIB"}"\n`);

await using engine = await createEngine();
for (const name of (await readdir(folder)).sort()) {
  const findings = await scanFile(engine, join(folder, name));
  if (findings === undefined) {
    console.log(name, "is too large to scan");
    continue;
  }
  for (const finding of findings) {
    console.log(name, finding.startLine, finding.ruleId);
  }
}
```

A file longer than `engine.maxInputBytes`, 10,000,000 bytes by default,
cannot be scanned whole. Raise the limit with `maxInputBytes`, up to
`Infinity`, if your program can hold such files in memory, or scan them
with the `rustleaks` command, which reads large files in parts. A file that
grows between the size check and the read rejects with
`InputTooLargeError`. The command also opens archives, scans Git history and
writes reports; this package does none of that.

A file name that is not valid UTF-8 can be passed as bytes: `path` also
takes a `Uint8Array`.

[`scan_tree.mjs`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/examples/scan_tree.mjs) is a complete
program built on this recipe. It skips `.git` folders, scans as many files
at once as the engine has workers and reports each file it cannot scan.

## Choosing rules

| Option | Rules |
| --- | --- |
| Nothing | Every built-in rule. |
| `rules: ["aws-access-token", "github-pat"]` | Only the named rules, like `--enable-rule`. A rule that a named rule needs through `[[rules.required]]` stays, but reports no findings. An unknown ID rejects with `ConfigError` with `kind` `"ruleSelection"`. An empty array rejects with `RangeError`. |
| `config: toml` | The rules in your TOML configuration, in the format described in [Configuration](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/configuration.md). They replace the built-in rules. |
| `config: toml` with `[extend] useDefault = true` | The built-in rules and your rules. |

`config` takes a string or UTF-8 bytes in a `Uint8Array`. A configuration
with `[extend] path = "..."` rejects with `ConfigError`, because the
package reads no files. Read the base file yourself and pass its text, or
use `useDefault = true`. An empty configuration builds an engine with no
rules, which finds nothing.

```js
import assert from "node:assert/strict";

import { createEngine } from "rustleaks";

const config = `
[extend]
useDefault = true

[[rules]]
id = "example-marker"
description = "An example rule"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
`;

await using engine = await createEngine({ config, rules: ["example-marker"] });
console.log(engine.rules.map((rule) => rule.id));
const { findings } = await engine.scanText("token: MARK-ABCD\n");
assert.deepEqual(
  findings.map((finding) => finding.secret),
  ["ABCD"],
);
```

`engine.rules` lists the rules that can report findings, in report order,
with `id`, `description`, `tags` and `keywords`.

A new version of the package can change a built-in rule, such as its regex,
entropy, keywords or allowlists, without changing its ID. To notice such a
change when you upgrade, record the SHA-256 of the built-in rules in a test
and compare it on each run:

```js
import assert from "node:assert/strict";

import { builtinRulesSha256 } from "rustleaks";

const digest = builtinRulesSha256();
assert.equal(digest.length, 64);
```

The digest changes only when the text of a built-in rule changes. When it
differs, read the Default rule changes of each version since the one you
recorded in the
[changelog](https://github.com/joshgarnett/rustleaks/blob/main/CHANGELOG.md).
`builtinRulesSha256()` loads the addon, as `createEngine()` does, and
throws a `LibraryError` when it cannot.

## Ignore files and baselines

An engine can leave out the findings that an ignore file or a baseline
covers, with the rules of the `rustleaks` command. The package reads no
files, so pass their contents, as strings or bytes:

- `ignoreFiles` takes the contents of ignore files in the
  `.rustleaksignore` and `.gitleaksignore` format. A scan leaves out a
  finding whose `fingerprint` a line names. Several files add up.
- `baseline` takes a JSON report of the `rustleaks` command, or of
  Gitleaks, as `--baseline-path` does. A scan leaves out a finding equal to
  an entry of the report. With a `redaction` above 0, for the engine or the
  scan, the match and the secret are not compared, as with `--redact`. A
  report that does not parse rejects with `ConfigError` with `kind`
  `"config"`; its message gives the line and column and quotes nothing of
  the report.

The package differs from the command in three ways. A report that does
not parse makes `createEngine` reject, while the command logs an error
and scans without the baseline. The package has no size limit for a
baseline, since you hold its bytes already; the command reads at most
256 MiB. And the package never scans commits, so an ignore file entry with
a commit, `commit:file:rule:line`, never matches.

See [Ignore files](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/configuration.md#ignore-files)
for the format. The `fingerprint` of each finding is the value to write in
an ignore file.

```js
import assert from "node:assert/strict";

import { createEngine } from "rustleaks";

const config = `
[[rules]]
id = "example-marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
`;
const text = "MARK-ABCD\nMARK-EFGH\n";

await using plain = await createEngine({ config });
const { findings } = await plain.scanText(text, { path: "app/.env" });
assert.deepEqual(
  findings.map((finding) => finding.fingerprint),
  ["app/.env:example-marker:1", "app/.env:example-marker:2"],
);

await using engine = await createEngine({ config, ignoreFiles: [`${findings[0].fingerprint}\n`] });
const kept = await engine.scanText(text, { path: "app/.env" });
assert.deepEqual(
  kept.findings.map((finding) => finding.startLine),
  [2],
);
```

## Options and defaults

Every engine option is a key of the object given to `createEngine`. An
option that is left out, or `undefined`, keeps its default. `null`, an
unknown key, a value of the wrong type and a number out of range reject,
with an error that names the option. Only the object's own properties are
read, each once, so a key inherited from a prototype is ignored. Getters
and Proxies work.

| Option | Default | Meaning |
| --- | --- | --- |
| `config` | The built-in rules | A TOML configuration; see [Choosing rules](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#choosing-rules). |
| `rules` | Every rule | The rule IDs to use, 1 to 4,096 of them. |
| `ignoreFiles` | None | The contents of ignore files, as strings or `Uint8Array`s; see [Ignore files and baselines](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#ignore-files-and-baselines). |
| `baseline` | None | A JSON report, as a string or a `Uint8Array`, whose findings scans leave out. |
| `workers` | One per CPU, up to the thread pool size and at most 12 | How many scans of the engine run at once, from 1 to the smaller of 256 and Node's thread pool size. See [Threads and the thread pool](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#threads-and-the-thread-pool). |
| `maxInputBytes` | 10,000,000 | The largest input, in bytes, inclusive. A longer input rejects with `InputTooLargeError`; it is never skipped. `Infinity` turns the limit off. |
| `maxResultBytes` | 67,108,864 (64 MiB) | The largest result buffer, at least 160 bytes. The findings of a scan cross from the addon in one buffer, and the limit covers the whole buffer with its 160-byte header; a larger one rejects with `ResultTooLargeError`. A value below 160 rejects with `RangeError`. |
| `maxQueuedBytes` | 67,108,864 (64 MiB) | The most bytes that byte scans waiting for a worker may hold. A byte scan that would go over rejects with `BusyError`. |
| `budget` | 100,000 finding records | Limits for each scan. See [Budgets, timeouts and cancellation](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#budgets-timeouts-and-cancellation). |
| `allowComments` | `true` | Whether a `rustleaks:allow` or `gitleaks:allow` comment on a line hides its findings. |
| `decodeDepth` | 0 | How many levels of base64, hex, percent and Unicode escapes to decode. 0 does not decode. |
| `base64Mode` | `"compatible"` | `"compatible"` or `"extended"`, as `--base64-mode` in the [command reference](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/cli-reference.md). |
| `redaction` | 0 | The percent of each secret to hide, from 0 to 100. See [Logging findings safely](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#logging-findings-safely). |

Numbers are whole numbers. A limit is a whole number from 0 to
`Number.MAX_SAFE_INTEGER`, or `Infinity` for no limit.

Each scan takes these options:

| Option | Default | Meaning |
| --- | --- | --- |
| `path` | No path | The path that path rules and path allowlists test, as a string or a `Uint8Array`, at most 32,768 bytes. |
| `signal` | None | An `AbortSignal` that cancels the scan. |
| `timeoutMs` | No timeout | Milliseconds from the call, from 1 to 2,147,483,647. 0 rejects, because other Node APIs use 0 for no timeout. |
| `allowComments`, `decodeDepth`, `base64Mode`, `redaction`, `budget` | The engine's value | Override the engine's option for this scan. A `budget` overrides the engine's budget field by field. |

None of these is a limit on the memory of the process. Each engine and
each scan in flight holds its own input, findings and result, and many
engines or many scans at once use memory for each.

Three defaults differ from the `rustleaks` command:

- The command decodes 5 levels. The package decodes none unless you set
  `decodeDepth: 5`.
- An input longer than 10,000,000 bytes rejects with `InputTooLargeError`.
  The command reads large files in parts and has no such limit.
- A scan stops with `BudgetExceededError` after 100,000 finding records.
  The command sets no finding record limit.

Allow comments are honored, as in the command. Anyone who can write the
scanned content can hide a secret with one. When you scan content that
other people write, such as uploads or messages, set `allowComments:
false`; see [Scanning content that other people
write](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#scanning-content-that-other-people-write).

```js
import assert from "node:assert/strict";

import { createEngine } from "rustleaks";

const config = `
[[rules]]
id = "example-marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
`;

await using engine = await createEngine({ config, allowComments: false });
const line = "token: MARK-ABCD  # rustleaks:allow\n";
assert.equal((await engine.scanText(line)).findings.length, 1);
assert.deepEqual((await engine.scanText(line, { allowComments: true })).findings, []);
const [finding] = (await engine.scanText("token: MARK-ABCD\n", { redaction: 100 })).findings;
assert.equal(finding.secret, "REDACTED");
```

## Text, bytes and offsets

`scanText` takes a string and scans it as UTF-8. `scanBytes` takes a
`Uint8Array`, which includes a `Buffer`, and copies it before it returns,
so changing the array afterwards does not change the scan. A view on a
detached, shared or resizable buffer rejects with `TypeError`.

Strings must be well formed. Node replaces a lone surrogate, such as
`"\ud800"`, with U+FFFD when it encodes a string, which would change the
offsets and could hide a match. So a lone surrogate in the text of
`scanText`, a `path`, a `config` or a rule ID rejects with
`TextEncodingError`. The error has the `field` and the `index`, not the
text.

Every offset and column counts bytes of the scanned input. For text, that is
UTF-8 bytes, not characters:

```js
import assert from "node:assert/strict";

import { createEngine } from "rustleaks";

const config = `
[[rules]]
id = "example-marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
`;

await using engine = await createEngine({ config });
const text = "é MARK-ABCD";
const [finding] = (await engine.scanText(text)).findings;
// "é" takes two bytes in UTF-8.
assert.deepEqual(finding.secretRange, [8, 12]);
const [start, end] = finding.secretRange;
assert.equal(Buffer.from(text).subarray(start, end).toString(), "ABCD");
```

The input limit applies to the UTF-8 length, which `scanText` measures when
it is called. A text scan that waits for a worker keeps your string and
encodes it when it starts.

`path` is the path that path rules and path allowlists test. A string is
the path as UTF-8. A `Uint8Array` is the path as bytes, for a file name that
is not valid UTF-8. An empty string or an empty array is the same as no
path. Each finding's `path` is your string, or for bytes one copy of them
made when the scan was called, which every finding of the result shares.
On Windows, rule path patterns test a path with `\` separators both as
given and with `/` separators.

## Findings

| Field | Meaning |
| --- | --- |
| `ruleId`, `description`, `tags` | The rule that matched. Findings in decoded text also have `decoded:NAME` and `decode-depth:N` tags. |
| `secret`, `match`, `line` | Strings: the secret, the text that the rule matched, and the line that holds the match, decoded from UTF-8 with invalid bytes replaced by U+FFFD. |
| `secretBytes()`, `matchBytes()`, `lineBytes()` | The exact bytes of the same three, in a new `Uint8Array` on each call. |
| `startLine`, `endLine`, `startColumn`, `endColumn` | The same values as the report fields of the command. See [Line and column numbers](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/reports.md#line-and-column-numbers). |
| `lastLine`, `lastColumn` | The line and column of the last byte of the match. They equal `endLine` and `endColumn`, except for a match that crosses the last line break of the input: the reports give it the start line as its end line and 0 as its end column. |
| `fingerprint` | The fingerprint that the command reports and that ignore files name: the path, the rule ID and the start line joined with `:`, such as `app/.env:aws-access-token:3`, or `:aws-access-token:3` without a path. On Windows each `\` of the path is `/`. A string, or a `Uint8Array` for a `Uint8Array` path. It holds no secret. |
| `secretRange`, `matchRange` | `[start, end]` byte offsets into the input, from `start` up to but not including `end`, so `subarray(start, end)` gives the bytes; or `null` when no exact range exists, as for decoded text. |
| `entropy` | The Shannon entropy of the secret. |
| `path` | The `path` given to the scan, or `undefined`. |
| `required` | The required findings of a rule with `[[rules.required]]`, in order, and an empty array for other rules. See below. |

Lines and columns follow the rules in [Line and column
numbers](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/reports.md#line-and-column-numbers): lines count from 1, and
columns count bytes. A finding of a rule that has only a `path` pattern,
such as `pkcs12-file`, has no ranges. Use the ranges, not the columns, to
find the secret in the input. On every line after the first, `line` starts
with the line break that ends the line before it, as in
`"\nsecond = ..."`.

Findings are frozen. Findings on one long line share its bytes, so many
findings on one large line do not copy it many times.

A rule with `[[rules.required]]` reports a finding only when the rules it
needs also match nearby. Each of those matches is a `RequiredFinding` in
`finding.required`, with `ruleId`, `secret`, `match`, `line`, the byte
methods, the four positions, `lastLine`, `lastColumn`, `secretRange` and `matchRange`, which mean
what they mean for a finding. A required finding can hold a real secret:
`rustleaks.association.aws-session-token`, for example, reports the session
token and keeps the AWS access key and secret access key that it needs as
required findings. Mask them too. `redactText` masks their secret ranges,
and the `redaction` option masks their secrets as it masks the finding's.

## Errors

Every method that returns a Promise rejects, and never throws. Wrong
argument types reject with `TypeError` and bad values with `RangeError`.
Every other error of the package is a subclass of `RustleaksError`. Its
`code` is fixed by its class:

| Error | `code` | When |
| --- | --- | --- |
| `ConfigError` | `ERR_RUSTLEAKS_CONFIG` | The configuration or the `baseline` does not load (`kind` `"config"`), or a selected rule does not exist or there are more than 4,096 rule IDs (`kind` `"ruleSelection"`). The message can quote configuration text, but never the baseline. |
| `InputTooLargeError` | `ERR_RUSTLEAKS_INPUT_TOO_LARGE` | The input is longer than `maxInputBytes`. It has `size` and `limit`. |
| `ResultTooLargeError` | `ERR_RUSTLEAKS_RESULT_TOO_LARGE` | The findings need a result larger than `maxResultBytes`. It has `limit` and `usage`. |
| `BusyError` | `ERR_RUSTLEAKS_BUSY` | Every worker is busy, and the waiting byte scans would hold more than `maxQueuedBytes`. |
| `ClosedError` | `ERR_RUSTLEAKS_CLOSED` | The engine is closed. |
| `TextEncodingError` | `ERR_RUSTLEAKS_TEXT_ENCODING` | A string with a lone surrogate. It has `field` (`"input"`, `"path"`, `"config"`, `"rules[N]"`, `"ignoreFiles[N]"`, `"baseline"` or `"text"` for `redactText`) and `index`. |
| `LibraryError` | `ERR_RUSTLEAKS_LIBRARY` | The addon cannot be used, or failed inside. `kind` is `"packageMissing"`, `"unsupportedPlatform"`, `"load"` or `"version"` (see [Troubleshooting](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#troubleshooting)), `"engine"` (a failure outside the configuration, such as an allocation) or `"panic"` (the addon caught an internal error; the engine stays usable). |
| `IncompleteScanError` | `ERR_RUSTLEAKS_INCOMPLETE` | The scan stopped early. Its subclasses are `ScanCancelledError`, `ScanTimeoutError` and `BudgetExceededError`. |
| `ScanCancelledError` | `ERR_RUSTLEAKS_CANCELLED` | The scan's `signal` was aborted. Its `name` is `"AbortError"` and its `cause` is `signal.reason`. |
| `ScanTimeoutError` | `ERR_RUSTLEAKS_TIMEOUT` | The scan's `timeoutMs` passed. Its `name` is `"TimeoutError"`. |
| `BudgetExceededError` | `ERR_RUSTLEAKS_BUDGET` | A budget ran out. It has `budget`, `limit`, `consumed` and `requested`. |

An `IncompleteScanError` has `termination` (`"cancelled"`, `"timeout"`,
`"budget"` or `"other"`) and `usage`. A scan that stops early returns no
findings, because they would not be a full result. A scan that was stopped
before it reached the engine, for example while it waited for a worker,
has a `usage` of all zeros.

`isRustleaksError(value)` tells whether a value is an error of this
package. Prefer it to `instanceof` where a test runner or a bundle can load
two copies of the package: each copy has its own classes, so `instanceof`
with the classes of one copy is false for the errors of the other.

No error message holds scanned input.

## Budgets, timeouts and cancellation

A `budget` limits one scan. Its fields are `decodedBytes`, `workUnits`,
`findingRecords` (100,000 by default), `findingPayloadBytes`,
`collectedSpans` and `normalizationBytes`. Each is a whole number,
`Infinity`, or `undefined` to keep the value that applies already.
[Scan budgets](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/resource-limits.md#scan-budgets)
says what each budget counts; the doc comments of `Budget` say it too.

A budget on the engine applies to every scan, and a budget given to a scan
overrides it field by field. A budget covers one scan: if you split one
file into many scans, add your own limits for the total.

`timeoutMs` counts from the call. It covers the wait for a worker of the
engine, the wait for a thread of Node's pool and the scan itself. When it
passes, the scan rejects with `ScanTimeoutError`. A scan whose timeout
passes while it waits for a worker never starts. A scan that waits for a
pool thread cannot leave the pool's queue, so it rejects when a thread
picks it up. For input that other people control, follow the
[untrusted-input guidance](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#scanning-content-that-other-people-write).

`signal` cancels a scan that waits or runs. An `AbortController` or
`AbortSignal.timeout(ms)` gives one; one signal can cancel many scans, even
when another listener on it stops the abort event. A signal that is already
aborted rejects at once.

```js
import { createEngine, ScanCancelledError } from "rustleaks";

await using engine = await createEngine({ maxInputBytes: Infinity });
const controller = new AbortController();
const scan = engine.scanText("password = x\n".repeat(1_000_000), { signal: controller.signal });
controller.abort(new Error("no longer needed"));
try {
  await scan;
} catch (error) {
  if (!(error instanceof ScanCancelledError)) throw error;
  console.log("stopped:", error.cause.message);
}
```

Cancellation is not immediate. A running scan stops at the engine's next
check, so it can stop after the deadline, and one pattern search cannot be
interrupted. A scan that completes before that check returns its findings,
even if the signal fired or the timeout passed after the engine's last
check.

## Threads and the thread pool

Scans and engine builds run on Node's own thread pool, the libuv pool that
also serves file system, DNS lookup, crypto and zlib work, not on the
JavaScript thread. Many scans can be in flight at once. The engine can
start a short-lived thread to compile a complex regular expression.

An engine runs at most `engine.workers` scans at a time. Other scans of the
engine wait in the order of the calls. A waiting byte scan holds its copy
of the input; those copies are bounded by `maxQueuedBytes`, and a byte scan
that would go over rejects with `BusyError`. So a byte input larger than
`maxQueuedBytes` can start when a worker is free but can never wait. A
waiting text scan keeps your string and is not counted.

The pool has 4 threads unless the `UV_THREADPOOL_SIZE` environment variable
sets another size, from 1 to 1,024, before the pool starts. Set it when you
start Node, as in `UV_THREADPOOL_SIZE=8 node server.js`. The default worker
count is one per CPU that the process may use, up to the pool size and at
most 12. An explicit `workers` value above 256 or above the pool size
rejects with `RangeError`.

The worker limit is per engine. A scan that has a worker can still wait for
a pool thread, behind other engines and behind your program's file reads,
and that wait counts against its timeout. While every pool thread scans,
file reads and DNS lookups wait for one too. If your program does much
file or network work while it scans, give the engine fewer workers than
the pool has threads, or raise `UV_THREADPOOL_SIZE`.

An engine belongs to the thread that created it. Create an engine in each
Worker thread that scans; engines, results and findings cannot be sent to
another thread.

## Closing and exit

`close()` stops new scans, rejects the scans that wait for a worker with
`ClosedError`, waits for the scans that are running, and frees the engine.
It does not cancel running scans. The engine is marked closed before
`close()` returns, calling it again returns the same Promise, and `await
using` calls it.

A pending build, scan or close keeps the process alive; an idle engine does
not. A scan in flight keeps its engine, so `(await createEngine()).scanText(text)`
works. An engine that is garbage collected without `close()` is freed, and
the package emits `RUSTLEAKS_ENGINE_NOT_CLOSED` the first time that happens
for each loaded package instance. Worker threads and separately loaded
package copies have their own warning state.

`process.exit()` and `worker.terminate()` wait for the scans and builds
that are running, as they wait for Node's own crypto and zlib work. They do
not cancel them, and scans that still wait for a worker never start. Where
a slow exit matters, give scans a timeout.

## Scanning content that other people write

When the content comes from people you do not control, such as uploads,
messages or pull requests:

- Set `allowComments: false`, so that a `rustleaks:allow` comment cannot
  hide a secret.
- Set `timeoutMs` on each scan, and a `budget`, so that input built to be
  slow or full of secret-shaped text cannot hold a worker or make a huge
  result.
- Set `maxInputBytes` to the largest input you accept.
- Treat an `IncompleteScanError` as "not scanned", never as clean.

[`untrusted_input.mjs`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/examples/untrusted_input.mjs)
does all four.

## Logging findings safely

Findings hold secrets in memory, and they are not erased when they are
freed. The same is true of your input and of the copies the package makes.

- `console.log(finding)`, `util.inspect`, `JSON.stringify(finding)` and
  `{ ...finding }` show the rule and the position, never `secret`, `match`
  or `line`. Those are getters on the prototype over private fields. Log
  the finding itself, or the fields you need, not those three. The same
  holds for each required finding in `finding.required`.
- `toJSON()` returns a plain object with the fields that hold no secret,
  and the `toJSON()` of each required finding in `required`.
  A byte `path` stays a `Uint8Array`, which `JSON.stringify` writes as an
  object with one key per byte, so convert it before you write JSON.
- `postMessage` and `structuredClone` throw for an engine, a result, a
  finding and an array of findings, so a copy can never arrive without its
  secrets or look like "no findings". To send a finding to another thread,
  send `toJSON()` and the byte methods.
- Error messages never hold scanned input. A `ConfigError` message can
  quote configuration text.
- `redaction: 100` replaces each secret with `REDACTED`. `secret` holds
  `REDACTED`, and `match` holds it in place of every secret that the scan
  reports in it and of each copy of the finding's own secret. `line` holds it in place of every secret that the scan
  reports on that line, including the encoded text of a secret found in
  decoded text. `secret` and `line` are then safe to log. `match` can hold
  more of a credential than its secret. A lower percent keeps the start of
  each secret and replaces the rest with `...`; the encoded text of a
  decoded secret is still replaced with `REDACTED`. Each required finding
  is masked the same way: its `secret` is masked, and its `line` holds
  the mask in place of every secret that the scan reports on that line.
  Its `match` holds the mask in place of every reported secret in it.

To log or store the scanned text itself, mask its secrets first with
`redactText(text, findings, percent)`. It returns a copy of the text with
the secret of each finding and of each of its required findings replaced
where it is. It masks them as the `redaction` option masks `line`:
`REDACTED` at 100, the default, and the start of the secret and `...`
below 100.

```js
import assert from "node:assert/strict";
import { createEngine, redactText } from "rustleaks";

const config = `
[[rules]]
id = "example-marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
`;

await using engine = await createEngine({ config });
const text = "token: MARK-ABCD\n";
const { findings } = await engine.scanText(text);
assert.equal(redactText(text, findings), "token: MARK-REDACTED\n");
assert.equal(redactText(text, findings, 50), "token: MARK-AB...\n");
```

Pass the text and the findings of the same scan, or their `toJSON()`
objects. A finding without a `secretRange`, such as one in decoded text, is
masked in the span of its lines and columns, the encoded text, with
`REDACTED` at any percent. Ranges that overlap or touch are masked as one,
and below 100 no part of a later secret in them is shown. Masks keep whole
UTF-8 characters. A `Uint8Array` gives a new `Uint8Array`. A string is
encoded as UTF-8, and the result is decoded as UTF-8. `percent` must be a
whole number from 1 to 100; other values throw a `RangeError`. Use 100 to
hide every secret completely. `redactText` runs in JavaScript and does not
load the addon.

## TypeScript

The package ships its declaration files, built with TypeScript 6.0. The
tests compile a program against them with TypeScript 5.7, 6.0 and 7.0;
older releases are not supported. Every export, option and error has a
doc comment that editors show. The declarations use Node's types, such as
`AbortSignal`, from `@types/node`, an optional peer dependency. Install it
and, with TypeScript 6 or later, which no longer loads every `@types`
package by default, name it in your `tsconfig.json`:

```json
{
  "compilerOptions": {
    "types": ["node"]
  }
}
```

```ts
import { createEngine, type Finding, type ScanOptions } from "rustleaks";

const options: ScanOptions = { path: "config/app.env", timeoutMs: 5_000 };
await using engine = await createEngine({ allowComments: false });
const findings: readonly Finding[] = (await engine.scanText("text", options)).findings;
```

`await using` needs the `esnext.disposable` library, which `@types/node`
adds.

Besides the functions and error classes, the package exports these types:
`Engine`, `EngineOptions`, `ScanOptions`, `DetectionOptions`, `Budget`,
`BudgetName`, `Base64Mode`, `Usage`, `Rule`, `ScanResult`, `Finding`,
`FindingJSON`, `RequiredFinding`, `RequiredFindingJSON`, `ConfigErrorKind`, `LibraryErrorKind`, `RustleaksErrorCode`
and `Termination`. It also exports the type of the second argument of each
error constructor that takes one: `ConfigErrorDetails`,
`InputTooLargeErrorDetails`, `ResultTooLargeErrorDetails`,
`TextEncodingErrorDetails`, `LibraryErrorDetails`,
`IncompleteScanErrorDetails` (also for `ScanCancelledError` and
`ScanTimeoutError`) and `BudgetExceededErrorDetails`. `BusyError` and
`ClosedError` take only a message.
`version` is the version of the package, the same as the version of the
addon that it loads.

## Bundlers, Next.js and serverless

The addon is a native file that `require` loads at run time from the
platform package. A bundler cannot put it inside a bundle.

- Mark `rustleaks` as external, so that the bundle loads it from
  `node_modules` at run time: `external: ["rustleaks"]` in esbuild and
  Rollup, `ssr.external` in a Vite server build, `externals` in webpack.
- Next.js: add it to `serverExternalPackages` in `next.config.js`, and use
  it only in server code:

```js
// next.config.js
module.exports = {
  serverExternalPackages: ["rustleaks"],
};
```

- Serverless functions and containers: install the packages on, or for,
  the system that runs the function. A `node_modules` folder made on a Mac
  holds only the macOS addon and fails on Linux. Install in the build image
  of the target system, or with `npm install --os=linux --cpu=x64
  --libc=glibc` (or `--libc=musl` for Alpine) where npm supports it.

## Examples

The [examples folder](https://github.com/joshgarnett/rustleaks/tree/main/bindings/node/examples/) holds short ES module
programs that use only Node and this package. Each one runs in the package
tests.

| Program | What it shows |
| --- | --- |
| [`scan_file.mjs`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/examples/scan_file.mjs) | Scan one file or standard input and exit with 1 when it holds a secret. |
| [`custom_rules.mjs`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/examples/custom_rules.mjs) | Add a rule to the built-in rules and select rules by ID. |
| [`scan_tree.mjs`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/examples/scan_tree.mjs) | Scan a folder, as many files at once as the engine has workers, with a timeout for each file. |
| [`untrusted_input.mjs`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/examples/untrusted_input.mjs) | Scan content that other people write, with allow comments off, a budget and a timeout. |
| [`cancel_scans.mjs`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/examples/cancel_scans.mjs) | Cancel scans with an `AbortSignal` and a timeout. |
| [`safe_logging.mjs`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/examples/safe_logging.mjs) | Log findings without their secrets. |

## Common mistakes

- Building a new engine for each scan. Build it once and reuse it, also
  for many scans at once.
- Passing a string to `scanBytes` or bytes to `scanText`. Both reject with
  `TypeError`. Offsets and columns count bytes, also for `scanText`.
- Treating a scan that stopped as clean. An empty `findings` array means
  the whole input was scanned. A scan that stops early rejects with
  `IncompleteScanError`; it never resolves with part of its findings.
- Logging `secret`, `match` or `line`. Log the finding or the fields you
  need.
- Scanning content that other people write with the defaults. Set
  `allowComments: false`, a `timeoutMs` and a `budget`; see
  [Scanning content that other people
  write](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#scanning-content-that-other-people-write).
- Expecting decoded findings. `decodeDepth` is 0 here and 5 in the command.
- Passing inputs over 10,000,000 bytes. They reject with
  `InputTooLargeError`; see [Scanning files and
  folders](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#scanning-files-and-folders).
- Bundling the package. Mark it external.
- Installing without optional dependencies, or copying `node_modules` from
  another system.
- Expecting the package to read files or to install the `rustleaks`
  command. It does neither.

## Troubleshooting

Importing the package never fails. The first `createEngine()` loads the
addon, and rejects with a `LibraryError` whose message says what to do.
After a failed load, the next `createEngine()` tries to load the addon
again. Each message starts as below.

| Message | Cause and fix |
| --- | --- |
| `rustleaks needs @rustleaks/binding-linux-x64-gnu, which is not installed.` (with your system's package) | The platform package was left out, by `--omit=optional`, `--no-optional`, `--ignore-optional` or a lockfile made without it, or a bundler replaced the `require`. Install again with optional dependencies: `npm install rustleaks@0.4.0`. Mark the package external in a bundler. |
| `rustleaks needs @rustleaks/binding-linux-x64-gnu on this system, but found only @rustleaks/binding-darwin-arm64: node_modules was installed on another system and copied here.` | `node_modules` came from another system, such as a Mac build copied into a Linux container. Run the install on the target system, or install for it as in [Bundlers, Next.js and serverless](https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md#bundlers-nextjs-and-serverless). |
| `... This Node uses musl, and the package found is for glibc.` | `node_modules` was installed on a glibc system, such as Debian, and runs on musl, such as Alpine, or the other way round. Install in the same image that runs the program. |
| `rustleaks needs Node.js 24 or later, and this is Node.js 22.12.0` (with your version) | The `LibraryError` has `kind` `"unsupportedPlatform"`. Upgrade Node to 24 or later. |
| `rustleaks has no native addon for freebsd x64.` (with your system) | No platform package exists for this system or CPU. Use the `rustleaks` command there. |
| `rustleaks has no native addon for a Node executable with no ELF interpreter (a static build) on linux x64.` | A statically linked Node cannot load addons. Use an official Node build. |
| `@rustleaks/binding-linux-x64-gnu did not load as a Node-API addon: it has no version constants.` | A bundler replaced the addon with a file path or a stub. Mark `rustleaks` as external, or add it to `serverExternalPackages` in Next.js. |
| `@rustleaks/binding-win32-x64-msvc cannot run on this Node, which does not export the Node-API function napi_create_external that the addon needs.` (with the function's name) | On Windows, a Node that is not an official Node.js build can lack a Node-API function that the addon needs. Use an official Node.js build. |
| `@rustleaks/binding-win32-x64-msvc has no exports:` | On Windows, this Node lacks a Node-API function and the addon could not name it, or a bundler replaced the addon with a stub. Use an official Node.js build, and mark `rustleaks` as external in a bundler. |
| `@rustleaks/binding-linux-x64-gnu is installed but its addon cannot load:` | Node could not load the addon file. The rest of the message is Node's error, also in `error.cause`. |
| `@rustleaks/binding-linux-x64-gnu is version 0.3.0-alpha.1 (native ABI 1, result format 1), but the rustleaks package is version 0.4.0 (native ABI 3, result format 2).` | The two packages come from different versions, as after a partial upgrade or with a lockfile that pins one of them. Install the same version of both: `npm install rustleaks@0.4.0`. |

## License

The JavaScript code of this package is under the MIT license. Each
`@rustleaks/binding-*` platform package holds the native addon and a
`THIRD_PARTY_NOTICES.txt` with the license texts and notices of the code
that the addon links.

The code lives in `bindings/node/` of
[joshgarnett/rustleaks](https://github.com/joshgarnett/rustleaks).
Report issues and send pull requests there.
