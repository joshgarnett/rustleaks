# rustleaks for Python

This guide is for Python developers who want to scan bytes or text for
secrets inside their own program. The `rustleaks` package runs the same
engine as the `rustleaks` command, in your process. It scans data that you
give it; it does not read files, run Git or write reports. It does not
install the `rustleaks` command; [Getting started](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/getting-started.md)
shows how to install that.

Before 1.0, a minor release, such as 0.5.0, can change the package API. A
patch release, such as 0.4.1, does not. Pin the version you install.

## Requirements

- CPython 3.12, 3.13, 3.14 or 3.15, in the standard build with the GIL.
- One of the eight supported targets, which each have a wheel:

| Platform | Wheel tags | Oldest system |
| --- | --- | --- |
| Linux x86_64 or ARM64 with glibc | `manylinux_2_28_x86_64`, `manylinux_2_28_aarch64` | glibc 2.28 |
| Linux x86_64 or ARM64 with musl, such as Alpine | `musllinux_1_2_x86_64`, `musllinux_1_2_aarch64` | musl 1.2 |
| macOS on Intel or Apple silicon | `macosx_14_0_x86_64`, `macosx_14_0_arm64` | macOS 14 |
| Windows x86_64 or ARM64 | `win_amd64`, `win_arm64` | |

If pip finds no wheel for your system, see [Install
problems](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#install-problems).

The package uses only the Python standard library. It loads the native
library from the `_native` folder inside the package, by absolute path. It
never searches the current folder or `PATH` for it.

Free-threaded CPython, PyPy and subinterpreters are not tested. The package
does not refuse them, but nothing checks that it works there.

The package and the native library have the same Rustleaks version. The
package writes it in the PEP 440 form that pip uses, such as 0.3.0a1 for
the pre-release 0.3.0-alpha.1. If the library is missing, is built for
another architecture or has another version, creating an engine raises
`LibraryError`.

## Install

PyPI has a wheel for each supported target:

```sh
python -m pip install rustleaks==0.4.0
```

With uv or Poetry:

```sh
uv add rustleaks==0.4.0
poetry add rustleaks==0.4.0
```

To check that a wheel was built by this repository, see [Verifying
releases](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/verifying-releases.md#python-wheels-and-go-libraries).

## A first scan

`Engine()` with no arguments loads every [built-in rule](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/built-in-rules.md).
Building an engine prepares rule matchers and indexes, so build it once and
reuse it.

```python
import rustleaks

# A synthetic key, split so that this file holds no complete key.
key = "AKIA" + "LALEMEL33243OLIB"
data = f'aws_key = "{key}"\n'.encode()
with rustleaks.Engine() as engine:
    result = engine.scan(data, path="config/app.env")

finding = result.findings[0]
assert finding.rule_id == "aws-access-token"
assert finding.secret == key.encode()
assert finding.start_line == 1
assert finding.path == "config/app.env"
assert result.usage.work_units > 0
print(finding)  # The repr leaves out the secret.
```

`scan` returns a `ScanResult`, a frozen dataclass with two fields.
`findings` is a tuple of `Finding` values in report order; an empty tuple
means that the whole input was scanned and nothing was found. `usage` is a
`Usage` value with what the scan used, in the units of the
[budgets](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#budgets-timeouts-and-cancellation). A scan that stops early
raises an error instead; see [Errors](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#errors). A `ScanResult` has no
truth value: `if engine.scan(data):` and `bool(result)` raise
`TypeError`, because a result is never empty. Test `result.findings`
instead.

## Scanning files and folders

The package scans bytes, so your program reads the files. Open them in
binary mode, pass the file name as `path`, so that path rules and path
allowlists apply, and scan a folder on a thread pool, because scans on
different threads run in parallel.

```python
import concurrent.futures
import os
import tempfile

import rustleaks


def scan_file(engine: rustleaks.Engine, path: str) -> tuple[rustleaks.Finding, ...] | None:
    """Returns the findings of one file, or None when it is too large."""
    with open(path, "rb") as file:
        if os.fstat(file.fileno()).st_size > engine.max_input_bytes:
            return None
        data = file.read()
    # The bytes of the file name, also when it is not valid UTF-8.
    return engine.scan(data, path=os.fsencode(path), timeout=30).findings


Result = tuple[rustleaks.Finding, ...] | None | OSError


def scan_folder(engine: rustleaks.Engine, folder: str) -> dict[str, Result]:
    def scan(path: str) -> Result:
        try:
            return scan_file(engine, path)
        except OSError as error:
            # An unreadable file or a broken link does not stop the others.
            return error

    paths = [
        os.path.join(parent, name)
        for parent, _folders, names in os.walk(folder)
        for name in sorted(names)
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=engine.workers) as pool:
        return dict(zip(paths, pool.map(scan, paths)))


with tempfile.TemporaryDirectory() as folder, rustleaks.Engine() as engine:
    with open(os.path.join(folder, "app.env"), "wb") as file:
        file.write(f'aws_key = "{"AKIA" + "LALEMEL33243OLIB"}"\n'.encode())
    for path, findings in scan_folder(engine, folder).items():
        if isinstance(findings, OSError):
            print(path, "cannot be read:", findings.strerror)
            continue
        if findings is None:
            print(path, "is too large to scan")
            continue
        for finding in findings:
            print(path, finding.start_line, finding.rule_id)
        assert [finding.rule_id for finding in findings] == ["aws-access-token"]
```

A file longer than `engine.max_input_bytes`, 10,000,000 bytes by default,
cannot be scanned whole. Raise the limit with `max_input_bytes`, up to
`rustleaks.UNLIMITED`, if your program can hold such files in memory, or
scan them with the `rustleaks` command, which reads large files in parts.
A file that grows between the size check and the read raises
`InputTooLargeError` in `scan`. The command also opens archives, scans Git
history and writes reports; this package does none of that.

[`scan_tree.py`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/examples/scan_tree.py) is a complete
program built on this recipe. It skips `.git` folders, reports each file it
cannot scan and sets its exit code from the results.

## Choosing rules

| Argument | Rules |
| --- | --- |
| Nothing | Every built-in rule. |
| `rules=["aws-access-token", "github-pat"]` | Only the named rules, like `--enable-rule`. A rule that a named rule needs through `[[rules.required]]` stays, but reports no findings. An unknown ID, or more than 4,096 IDs, raises `ConfigError` with `kind == "rule_selection"`. |
| `config=toml` | The rules in your TOML configuration, in the format described in [Configuration](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/configuration.md). They replace the built-in rules. |
| `config=toml` with `[extend] useDefault = true` | The built-in rules and your rules. |

`config` takes a `str` or UTF-8 `bytes`. A configuration with
`[extend] path = "..."` raises `ConfigError`, because the package reads no
files. Read the base file yourself and pass its text, or use
`useDefault = true`. An empty configuration builds an engine with no rules,
which finds nothing.

```python
import rustleaks

config = """
[extend]
useDefault = true

[[rules]]
id = "example-marker"
description = "An example rule"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
"""

with rustleaks.Engine(config=config, rules=["example-marker"]) as engine:
    print([rule.id for rule in engine.rules])
    result = engine.scan(b"token: MARK-ABCD\n")
    assert [finding.secret for finding in result.findings] == [b"ABCD"]
```

`engine.rules` is a tuple of the rules that can report findings, in report
order, as `Rule` values with `id`, `description`, `tags` and `keywords`.

A new version of the package can change a built-in rule, such as its regex,
entropy, keywords or allowlists, without changing its ID. To notice such a
change when you upgrade, record the SHA-256 of the built-in rules in a test
and compare it on each run:

```python
import rustleaks

digest = rustleaks.builtin_rules_sha256()
assert len(digest) == 64
```

The digest changes only when the text of a built-in rule changes. When it
differs, read the Default rule changes of each version since the one you
recorded in the
[changelog](https://github.com/joshgarnett/rustleaks/blob/main/CHANGELOG.md).

## Ignore files and baselines

An engine can leave out the findings that an ignore file or a baseline
covers, with the rules of the `rustleaks` command. The package reads no
files, so pass their contents, as `str` or `bytes`:

- `ignore_files` takes a list of ignore files in the `.rustleaksignore`
  and `.gitleaksignore` format. A scan leaves out a finding whose
  `fingerprint` a line names. The files add up.
- `baseline` takes a JSON report of the `rustleaks` command, or of
  Gitleaks, as `--baseline-path` does. A scan leaves out a finding equal to
  an entry of the report. With a `redaction` above 0, for the engine or the
  scan, the match and the secret are not compared, as with `--redact`. A
  report that does not parse raises `ConfigError` with `kind == "config"`;
  its message gives the line and column and quotes nothing of the report.

The package differs from the command in three ways. A report that does
not parse makes `Engine` raise, while the command logs an error and scans
without the baseline. The package has no size limit for a baseline, since
you hold its bytes already; the command reads at most 256 MiB. And the
package never scans commits, so an ignore file entry with a commit,
`commit:file:rule:line`, never matches.

See [Ignore files](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/configuration.md#ignore-files)
for the format. The `fingerprint` of each finding is the value to write in
an ignore file.

```python
import rustleaks

config = """
[[rules]]
id = "example-marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
"""
data = b"MARK-ABCD\nMARK-EFGH\n"

with rustleaks.Engine(config=config) as engine:
    findings = engine.scan(data, path="app/.env").findings
assert [finding.fingerprint for finding in findings] == [
    "app/.env:example-marker:1",
    "app/.env:example-marker:2",
]

with rustleaks.Engine(config=config, ignore_files=[findings[0].fingerprint + "\n"]) as engine:
    kept = engine.scan(data, path="app/.env").findings
assert [finding.start_line for finding in kept] == [2]
```

## Options and defaults

Every option is a keyword argument of `Engine`, except `path`, which only
`scan` and `scan_text` take. `None`, the default, keeps the value of the
native library.

| Option | Default | Meaning |
| --- | --- | --- |
| `ignore_files` | None | A list of ignore files, as `str` or `bytes`; see [Ignore files and baselines](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#ignore-files-and-baselines). |
| `baseline` | None | A JSON report, as `str` or `bytes`, whose findings scans leave out. |
| `workers` | One per CPU that the process may use, up to 12 | How many scans the engine runs at once, from 1 to 256. |
| `max_input_bytes` | 10,000,000 | The largest input, in bytes. A longer input raises `InputTooLargeError`; it is never skipped. `rustleaks.UNLIMITED` turns the limit off. |
| `budget` | 100,000 finding records | A `Budget` with limits for each scan. See [Budgets, timeouts and cancellation](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#budgets-timeouts-and-cancellation). |
| `allow_comments` | `True` | Whether a `rustleaks:allow` or `gitleaks:allow` comment on a line hides its findings. |
| `decode_depth` | 0 | How many levels of base64, hex, percent and Unicode escapes to decode. 0 does not decode. |
| `base64_mode` | `"compatible"` | `"compatible"` or `"extended"`, as `--base64-mode` in the [command reference](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/cli-reference.md). |
| `redaction` | 0 | The percent of each secret to hide, from 0 to 100. See [Logging findings safely](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#logging-findings-safely). |
| `path` (scans only) | No path | The path that path rules and path allowlists test, a `str`, `bytes` or `os.PathLike` of at most 32,768 bytes. A longer path raises `ValueError`. See [Bytes, text and offsets](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#bytes-text-and-offsets). |

Three defaults differ from the `rustleaks` command:

- The command decodes 5 levels. The package decodes none unless you set
  `decode_depth=5`.
- An input longer than 10,000,000 bytes raises `InputTooLargeError`. The
  command reads large files in parts and has no such limit.
- A scan stops with `BudgetExceededError` after 100,000 finding records.
  The command sets no finding record limit.

Allow comments are honored, as in the command. Anyone who can write the
scanned content can hide a secret with one. When you scan content that
other people write, such as uploads or messages, set
`allow_comments=False`.

`scan` and `scan_text` take `allow_comments`, `decode_depth`,
`base64_mode`, `redaction` and `budget` too. A value there applies to that
scan only.

```python
import rustleaks

config = """
[[rules]]
id = "example-marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
"""

with rustleaks.Engine(config=config, allow_comments=False) as engine:
    line = b"token: MARK-ABCD  # rustleaks:allow\n"
    assert len(engine.scan(line).findings) == 1
    assert engine.scan(line, allow_comments=True).findings == ()
    (finding,) = engine.scan(b"token: MARK-ABCD\n", redaction=100).findings
    assert finding.secret == b"REDACTED"
```

## Bytes, text and offsets

`scan` takes any bytes-like object: `bytes`, `bytearray`, `memoryview`,
`array.array` or any other object with the buffer protocol. A `bytes`
object is passed to the native library without a copy. Any other object is
copied once, before the scan, so changing it during the scan does not change
the result.

`scan_text` takes a `str` and encodes it as strict UTF-8. Text with a lone
surrogate, such as `"\ud800"`, raises `TextEncodingError`. The error has
`field`, the argument that holds the text, and `position`, the index of the
character, never the text.

Every offset and column counts bytes of the scanned input. For text, that is
UTF-8 bytes, not characters:

```python
import rustleaks

config = """
[[rules]]
id = "example-marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
"""

with rustleaks.Engine(config=config) as engine:
    text = "é MARK-ABCD"
    (finding,) = engine.scan_text(text).findings
    # "é" takes two bytes in UTF-8.
    assert finding.secret_range == range(8, 12)
    assert text.encode()[finding.secret_range.start:finding.secret_range.stop] == b"ABCD"
```

The input limit applies to the encoded bytes. `scan_text` rejects a `str`
with more characters than the limit before it encodes it.
`engine.max_input_bytes` gives the engine's limit.

`path` is the path that path rules and path allowlists test, as a `str`,
`bytes` or `os.PathLike` value, of at most 32,768 bytes. A `str` path is
encoded as strict UTF-8. A `bytes` path is passed unchanged, so a file name
that is not valid UTF-8 works as `bytes`, such as `os.fsencode(name)` or a
name from `os.listdir(b".")`. Findings report the path as given: `str` for
a `str` path and `bytes` for a `bytes` path. An empty path is the same as
no path. A longer path raises `ValueError`. On Windows, rule path patterns
test a path with `\` separators both as given and with `/` separators.

## Findings

A `Finding` is a frozen dataclass:

| Field | Meaning |
| --- | --- |
| `rule_id`, `description`, `tags` | The rule that matched. Findings in decoded text also have `decoded:NAME` and `decode-depth:N` tags. |
| `secret`, `match`, `line` | `bytes`: the secret, the text that the rule matched, and the line that holds the match. |
| `start_line`, `end_line`, `start_column`, `end_column` | The same values as the report fields of the command. See [Line and column numbers](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/reports.md#line-and-column-numbers). |
| `last_line`, `last_column` | The line and column of the last byte of the match. They equal `end_line` and `end_column`, except for a match that crosses the last line break of the input: the reports give it the start line as its end line and 0 as its end column. |
| `secret_range`, `match_range` | `range` of byte offsets into the input, or `None` when no exact range exists, as for decoded text. |
| `entropy` | The Shannon entropy of the secret. |
| `path` | The `path` given to the scan, as `str` or `bytes`, or `None`. |
| `fingerprint` | The fingerprint that the command reports and that ignore files name: the path, the rule ID and the start line joined with `:`, such as `"app/.env:aws-access-token:3"`, or `":aws-access-token:3"` without a path. On Windows each `\` of the path is `/`. `bytes` for a `bytes` path, and `str` otherwise. It holds no secret. |
| `required` | A tuple of `RequiredFinding`: the matches of the rules that the finding's rule needs through `[[rules.required]]`, in order. It is empty for other rules. |

Lines and columns follow the rules in [Line and column
numbers](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/reports.md#line-and-column-numbers): lines count from 1, and
columns count bytes. A finding of a rule that has only a `path` pattern,
such as `pkcs12-file`, has no ranges. Use the ranges, not the columns, to
find the secret in the input. On every line after the first, `line` starts
with the line break that ends the line before it, as in
`b"\nsecond = ..."`.

Findings with the same long line share one `bytes` object for `line`, so
many findings on one large line do not copy it many times.

A `RequiredFinding` is a frozen dataclass with the fields `rule_id`,
`secret`, `match`, `line`, `start_line`, `end_line`, `start_column`,
`end_column`, `last_line`, `last_column`, `secret_range` and
`match_range`, which mean what they mean
in a `Finding`. A required finding can hold a real secret. For example,
`rustleaks.association.aws-session-token` reports an AWS session token, and
its required findings hold the access key ID and the secret access key
next to it. Treat them as you treat the finding's own secret.

## Errors

Every error of the package is a subclass of `rustleaks.Error`. Wrong
argument types raise `TypeError` and bad values raise `ValueError`. A
`bool` is not accepted where a number is expected.

| Error | When |
| --- | --- |
| `ConfigError` | The configuration or the `baseline` does not load (`kind == "config"`), or a selected rule does not exist or `rules` names more than 4,096 IDs (`kind == "rule_selection"`). The message can quote configuration text, but never the baseline. |
| `InputTooLargeError` | The input is longer than `max_input_bytes`. It has `size` and `limit`. |
| `IncompleteScanError` | The scan stopped early. Its subclasses are `ScanCancelledError`, `ScanTimeoutError` and `BudgetExceededError`. |
| `ClosedError` | The engine is closed, or was created before the process forked. |
| `LibraryError` | The native library cannot be used, or failed inside. `kind` is `"load"` (missing, cannot load or lacks an export), `"version"` (another ABI number or version), `"engine"` (a failure outside the configuration, such as a thread that cannot start in a restricted process, or a call that the library rejected) or `"panic"` (the library caught an internal error; the engine stays usable). |
| `TextEncodingError` | Text that UTF-8 cannot encode, such as a lone surrogate: the text given to `scan_text`, a `str` path, a `config` string, a rule ID, an ignore file or a `baseline` string. It has `field` (`"text"`, `"path"`, `"config"`, `"rules[N]"`, `"ignore_files[N]"` or `"baseline"`) and `position`. A path from `os.listdir` or `os.walk` with a name that is not valid in the file system encoding holds such surrogates; pass `os.fsencode(path)` instead. |

A status that this version of the package does not name raises
`rustleaks.Error` itself. A `LibraryError` with `kind == "load"` or
`"version"` comes from the first engine or token, and the next one tries to
load the library again.

A scan checks its arguments in this order and raises the first error:
argument types, values and encoding, then the input size, a closed engine,
a cancelled `CancelToken` and a passed `timeout`. Only then does it wait for
a free worker. One exception: `scan_text` raises `InputTooLargeError` for a
text with more characters than `max_input_bytes` before it encodes the
text, so it does not report a lone surrogate in such a text. Checking the
encoding first would encode the whole text only to reject it.

An `IncompleteScanError` has `termination` (`"cancelled"`, `"timeout"`,
`"budget"` or `"other"`) and `usage`, a `Usage` value with what the scan
used. For a budget, `budget` names the budget that ran out, and `limit`,
`consumed` and `requested` give its limit, the amount used and the amount
asked for. A scan that stops early returns no findings, because they would
not be a full result.

## Budgets, timeouts and cancellation

A `Budget` limits one scan. Its fields are `decoded_bytes`, `work_units`,
`finding_records` (100,000 by default), `finding_payload_bytes`,
`collected_spans` and `normalization_bytes`. Each is a number,
`rustleaks.UNLIMITED`, or `None` to keep the value that applies already.
[Scan budgets](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/resource-limits.md#scan-budgets)
says what each budget counts; the `Budget` docstring says it too.

A budget on the engine applies to every scan, and a budget given to `scan`
overrides it field by field. A budget covers one scan: if you split one
file into many scans, add your own limits for the total.

`timeout` is a number of seconds. It covers the wait for a free worker and
the scan itself. When it passes, the scan raises `ScanTimeoutError`. A scan
that completes returns its findings, even if the timeout passed after the
engine's last check. Set a timeout or a budget when you scan input that
other people control.

A `CancelToken` stops the scans that it is passed to. Call `cancel()` from
any thread. A cancelled token stays cancelled.

```python
import threading

import rustleaks

with rustleaks.Engine() as engine:
    token = rustleaks.CancelToken()
    threading.Timer(0.01, token.cancel).start()
    try:
        engine.scan(b"password = 'x'\n" * 100_000, cancel=token, timeout=30)
    except rustleaks.IncompleteScanError as error:
        print("stopped:", error.termination)
```

Cancellation is not immediate. The engine checks the token and the timeout
between steps, and one pattern search cannot be interrupted.

Python runs signal handlers, and raises `KeyboardInterrupt` for Ctrl-C, only
between native calls, so an interrupt during a scan waits until the scan
returns. To stop long scans on Ctrl-C, give them a `timeout`, or set their
`CancelToken` from the signal handler.

## Threads, asyncio and closing

An `Engine` can be used from many threads at once. Native calls release the
GIL, so scans on different threads run in parallel. The engine runs at most
`engine.workers` scans at a time; other scans wait for a free worker, in no
fixed order, and the wait counts against their timeout.

Detection is synchronous. To scan from `asyncio` code, run the scan on a
thread, for example with `asyncio.to_thread`. Cancelling the asyncio task
does not stop the scan on its thread, so pass a `CancelToken` and cancel it
too, or give the scan a `timeout`:

```python
import asyncio

import rustleaks


async def scan(
    engine: rustleaks.Engine, data: bytes, **options: object
) -> rustleaks.ScanResult:
    """Scans on a thread. Cancelling the task also cancels the scan."""
    token = rustleaks.CancelToken()
    try:
        return await asyncio.to_thread(engine.scan, data, cancel=token, **options)
    except asyncio.CancelledError:
        token.cancel()
        raise


async def main() -> None:
    with rustleaks.Engine() as engine:
        results = await asyncio.gather(
            scan(engine, b"first = 1\n"),
            scan(engine, b"second = 2\n", timeout=10),
        )
    assert [result.findings for result in results] == [(), ()]


asyncio.run(main())
```

Two limits apply to how many scans run at once: the threads of the
executor and `engine.workers`. The default executor, which
`asyncio.to_thread` uses, has as many threads as CPUs plus 4, up to 32. A
scan that waits for a worker holds its executor thread while it waits.

`close()` stops new scans, waits for the scans that are running, and frees
the engine. It does not cancel them. Scans that wait for a worker when
`close()` starts, and later scans, raise `ClosedError`.
Calling `close()` again does nothing. A `with` block calls `close()` at the
end. An engine that is not closed is freed when it is garbage collected.

Do not call `close()` from a signal handler or from another place that can
run in the middle of a scan on the same thread. It would wait for that scan,
which cannot finish. When the scan is already running in the library,
`close()` sees this and raises `RuntimeError`. When the signal arrives while
the thread is still starting or ending a scan, `close()` can wait forever.
In a signal handler, set a `CancelToken` or a flag, and close the engine
after the scan returns.

Engines, tokens, scan results and findings cannot be pickled. Engines and
tokens cannot be copied.

## Fork

After `os.fork()`, engines created before the fork are closed in the child,
and their scans raise `ClosedError`. The child can create new engines. This
keeps servers that fork worker processes working: create the engines in the
workers, or create new ones there. Python warns about `fork` in a process
with threads, and every engine has native threads. Prefer the `spawn` or
`forkserver` start methods of `multiprocessing` when you can.

## Logging findings safely

Findings hold secret bytes in memory, and they are not erased when they are
freed. The same is true of your input.

- `repr(finding)` and `str(finding)` show the rule and the position, never
  `secret`, `match` or `line`, also for the required findings in
  `required`. Log the finding itself, or the fields you need, not those
  three fields.
- Error messages never hold scanned bytes. A `ConfigError` message can
  quote configuration text.
- The traceback of an error from `scan` or `scan_text` holds the frames of
  the package, and their local variables hold the input. An error reporter
  that records local variables, as some crash reporting services do, sends
  the scanned bytes with the error. Turn that option off, or catch the
  error and report a new one.
- `redaction=100` replaces each secret with `REDACTED`. `secret` holds
  `REDACTED`, and `match` holds it in place of every secret that the scan
  reports in it and of each copy of the finding's own secret. `line` holds it in place of every secret that the scan
  reports on that line, including the encoded text of a secret found in
  decoded text. `secret` and `line` are then safe to log. `match` can hold
  more of a credential than its secret. A lower percent keeps the start of
  each secret and replaces the rest with `...`; the encoded text of a
  decoded secret is still replaced with `REDACTED`. The secrets of the
  required findings are masked in the same way.
- `dataclasses.asdict(finding)` and similar helpers copy every field,
  including the secret.

To log or store the scanned text itself, mask its secrets first with
`redact_text(text, findings, percent=100)`. It returns a copy of the text
with the secret of each finding, and of each of its required findings,
replaced where it is. It masks them as the `redaction` option masks
`line`: `REDACTED` at 100, the default, and the start of the secret and
`...` below 100.

```python
import rustleaks

config = """
[[rules]]
id = "example-marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
"""

with rustleaks.Engine(config=config) as engine:
    text = "token: MARK-ABCD\n"
    findings = engine.scan_text(text).findings
    assert rustleaks.redact_text(text, findings) == "token: MARK-REDACTED\n"
    assert rustleaks.redact_text(text.encode(), findings, 50) == b"token: MARK-AB...\n"
```

Pass the text and the findings of the same scan. A finding or required
finding without a `secret_range`, such as one in decoded text, is masked in the span of its
lines and columns, the encoded text, with `REDACTED` at any percent.
Ranges that overlap or touch are masked as one, and below 100 no part of a
later secret in them is shown. Masks keep whole UTF-8 characters.
`percent` must be from 1 to 100; other values raise `ValueError`. Use 100
to hide every secret completely. Bytes-like text gives `bytes`. A `str` is
encoded as `scan_text` encodes it, and the result is decoded as UTF-8.
A `percent` that is not an `int` raises `TypeError`.

## Examples

The [examples folder](https://github.com/joshgarnett/rustleaks/tree/main/bindings/python/examples/) holds short programs
that use only the standard library. Each one runs in the package's tests.

| Program | What it shows |
| --- | --- |
| [`scan_file.py`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/examples/scan_file.py) | Scan one file or standard input and exit with 1 when it holds a secret. |
| [`custom_rules.py`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/examples/custom_rules.py) | Add a rule to the built-in rules and select rules by ID. |
| [`scan_tree.py`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/examples/scan_tree.py) | Scan a folder on a thread pool, with a timeout for each file. |
| [`untrusted_input.py`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/examples/untrusted_input.py) | Scan content that other people write, with allow comments off, a budget and a timeout. |
| [`async_scan.py`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/examples/async_scan.py) | Scan from `asyncio` code and cancel scans with their task. |
| [`safe_logging.py`](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/examples/safe_logging.py) | Log findings without their secrets. |

## Common mistakes

- Building a new `Engine` for each scan. Build it once and reuse it, also
  from many threads.
- Passing a `str` to `scan`. It raises `TypeError`; use `scan_text`.
  Offsets and columns count bytes, also for `scan_text`.
- Treating a scan that stopped as clean. Empty `findings` mean the whole
  input was scanned. A scan that stops early raises
  `IncompleteScanError`; it never returns partial findings.
- Logging `secret`, `match` or `line`. Log the finding or the fields you
  need. `dataclasses.asdict(finding)` copies the secret.
- Scanning content that other people write with the defaults. Set
  `allow_comments=False`, and a `timeout` or a `Budget`.
- Expecting decoded findings. `decode_depth` is 0 here and 5 in the
  command.
- Passing inputs over 10,000,000 bytes. They raise `InputTooLargeError`;
  see [Scanning files and folders](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#scanning-files-and-folders).
- Cancelling an asyncio task and expecting the scan to stop. Cancel its
  `CancelToken` too.
- Expecting the package to read files or to install the `rustleaks`
  command. It does neither.
- Installing without a version. A later minor release can change the API.
  Pin it.

## Install problems

There is no source distribution, so pip installs only a wheel. On a
system that no wheel fits, pip says `No matching distribution found for
rustleaks` and does not say why. `python -m pip debug --verbose` lists the
wheel tags that your interpreter accepts. Compare them with the tags in
[Requirements](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#requirements).

| Case | Cause and fix |
| --- | --- |
| CPython 3.11 or older | The package needs CPython 3.12 or later. |
| macOS 13 or older | The macOS wheels are tagged `macosx_14_0` and need macOS 14 or later. |
| glibc older than 2.28, such as Amazon Linux 2, CentOS 7 or Ubuntu 18.04 | The glibc wheels are tagged `manylinux_2_28`. `ldd --version` prints the glibc version. |
| musl older than 1.2, such as Alpine before 3.13 | The musl wheels are tagged `musllinux_1_2`. |
| 32-bit Python, another CPU such as armv7, ppc64le, s390x or riscv64, or another system such as FreeBSD | No wheel exists. |
| An old pip | `manylinux_2_28` tags need pip 20.3 or later, and `musllinux_1_2` tags need pip 21.2 or later. The pip that comes with CPython 3.12 reads both. Run `python -m pip install --upgrade pip`. |
| pip, uv or Poetry does not choose the pre-release | They choose a pre-release only when no stable release fits the requirement. Pin the version, as in [Install](https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md#install). |
| PyPy or free-threaded CPython | The wheel tags name no interpreter, so pip can install the wheel on such a build of Python 3.12 or later, but these builds are not tested. |
| `LibraryError` with `kind == "load"` | The library in the package is missing or cannot load, for example in an environment copied from another machine, or shared by an x86_64 and an arm64 Python on a Mac with Apple silicon. The message names the library path, the interpreter and the platform. Reinstall the package with the interpreter that runs your program: `python -m pip install --force-reinstall rustleaks==0.4.0`. |
| `LibraryError` with `kind == "version"` | The Python files and the library come from different versions, as after a partly failed upgrade. Reinstall the package as above. |

## License

The Python code is under the MIT license. The native library in each wheel
also holds code under BSD-3-Clause, Apache-2.0 and Apache-2.0 WITH
LLVM-exception; the wheel's `licenses` folder holds every license text and
notice.

The code lives in `bindings/python/` of
[joshgarnett/rustleaks](https://github.com/joshgarnett/rustleaks).
Report issues and send pull requests there.
