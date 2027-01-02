# rustleaks-go

The Go package `github.com/joshgarnett/rustleaks-go` scans bytes and text
for secrets inside your program. It runs the same engine and the same
built-in rules as the
[`rustleaks` command](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/getting-started.md),
through a small C library written in Rust.

The package scans what you pass to it. It does not read files, archives or
Git history, and it has no baselines, ignore files or fingerprints. For
those, use the `rustleaks` command or
[the Rust library](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/library.md).

Before 1.0, a minor release, such as v0.5.0, can change the package API. A
patch release, such as v0.4.1, does not. Pin the version you install.

## Install

```sh
go get github.com/joshgarnett/rustleaks-go@v0.4.0
```

`go get` without a version gives the newest release, which can be a later
minor release. The package needs Go 1.27 or later.

To check the native library that Go downloads, see [Verifying
releases](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/verifying-releases.md#python-wheels-and-go-libraries).

### Requirements

The native library for each system is in its own module under `lib/`. A
build downloads only the module for its system. `go mod tidy` and
`go mod vendor` download all eight.

| System | Module | What a build needs |
| --- | --- | --- |
| Linux x86_64 and ARM64 with glibc | `lib/linux-amd64`, `lib/linux-arm64` | cgo: a C compiler and `CGO_ENABLED=1` |
| Linux x86_64 and ARM64 with musl, such as Alpine Linux | `lib/linux-amd64-musl`, `lib/linux-arm64-musl` | cgo, a C compiler for musl, and `-tags musl` |
| macOS x86_64 and Apple silicon | `lib/darwin-amd64`, `lib/darwin-arm64` | cgo and the Xcode Command Line Tools (`xcode-select --install`) |
| Windows x86_64 and ARM64 | `lib/windows-amd64`, `lib/windows-arm64` | Nothing: no cgo and no C compiler |

On Linux and macOS the package links the Rust static library into your
program with cgo, so the program needs no shared library from this package
at run time. The macOS libraries are built for macOS 14 and later. On
Windows the package loads the Rust DLL with the `syscall` package, so it
builds with or without cgo; see [Windows library](#windows-library).

On musl, such as Alpine Linux, install a C compiler and build with the
`musl` tag:

```sh
apk add build-base
go build -tags musl ./...
```

For a static musl program, add
`-ldflags='-linkmode=external -extldflags=-static'`.

Cross-compiling for Linux or macOS needs cgo and a C compiler for the
target, for example `CC=aarch64-linux-gnu-gcc CGO_ENABLED=1 GOOS=linux
GOARCH=arm64 go build`. Cross-compiling for Windows needs no C compiler.

CI runs the package tests on Linux x86_64 and ARM64 with glibc and with
musl, on macOS x86_64 and Apple silicon, and on Windows x86_64 and ARM64.

## Quick start

The key in this example is synthetic test data, built from two parts so
that the source holds no complete key.

```go
package main

import (
	"context"
	"fmt"
	"log"

	rustleaks "github.com/joshgarnett/rustleaks-go"
)

func main() {
	engine, err := rustleaks.New()
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	input := "string AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";\n"
	result, err := engine.ScanString(context.Background(), input, rustleaks.WithPath("src/app.go"))
	if err != nil {
		log.Fatal(err)
	}
	for _, f := range result.Findings {
		// Printing a finding shows the rule and position, not the secret.
		fmt.Println(f)
	}
}
```

It prints:

```text
{RuleID:aws-access-token Path:src/app.go StartLine:1 EndLine:1 StartColumn:20 EndColumn:39}
```

Build an `Engine` once and reuse it, because `New` prepares rule matchers
and indexes. `ScanString` takes a `string` and `ScanBytes` takes a
`[]byte`. Both return a `Result`: `Findings` holds the findings in report
order, or `nil` when there are none, and `Usage` says what the scan used,
in the units of the [budgets](#budgets).

The code in this guide comes from the package's
[examples](https://pkg.go.dev/github.com/joshgarnett/rustleaks-go#pkg-examples),
which `go test github.com/joshgarnett/rustleaks-go` runs.

## Common tasks

### Scan content that other people write

Anyone who can write the scanned content can add a `rustleaks:allow` or
`gitleaks:allow` comment to hide a secret on its line. For uploads, pull
requests and other content you do not control, turn allow comments off:

```go
// Options for content that other people write: no allow comments,
// decoding as the rustleaks command does, and two scans at once.
engine, err := rustleaks.New(
	rustleaks.WithAllowComments(false),
	rustleaks.WithDecodeDepth(5),
	rustleaks.WithWorkers(2),
)
```

Give each scan a deadline, and keep the [budgets](#budgets) and the input
limit, so that one input cannot hold a worker for long:

```go
// Set a deadline for untrusted input.
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()
result, err := engine.ScanBytes(ctx, []byte("nothing to find here\n"))
if errors.Is(err, context.DeadlineExceeded) {
	fmt.Println("the scan ran out of time")
	return
}
```

### Scan as the command does

The command decodes 5 levels of encoded text, and the package decodes none
by default. `WithDecodeDepth(5)` decodes as the command does. A finding in
decoded text has a tag such as `decoded:base64`.

### Add a rule to the built-in rules

```go
config := []byte(`
[extend]
useDefault = true

[[rules]]
id = "example-ticket"
description = "Example ticket token"
regex = '''TICKET-([0-9]{6})'''
secretGroup = 1
keywords = ["ticket-"]
`)
engine, err := rustleaks.New(rustleaks.WithConfig(config))
```

### Use only some rules

```go
engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"))
```

### Leave out findings with an ignore file or a baseline

`WithIgnoreFile` and `WithBaseline` leave out the findings that an ignore
file or a baseline covers, with the rules of the `rustleaks` command. The
package reads no files, so pass their contents. An ignore file holds one
fingerprint on each line, as `Finding.Fingerprint` gives it; see
[Ignore files](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/configuration.md#ignore-files).
Several `WithIgnoreFile` options add up.

```go
// An ignore file holds one fingerprint on each line.
ignores := []byte(result.Findings[0].Fingerprint + "\n")
engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"), rustleaks.WithIgnoreFile(ignores))
```

A baseline is a JSON report of the command, as `--baseline-path` takes
it. A finding equal to an entry of the report is left out. With a
redaction percent above 0, for the engine or the scan, the match and the
secret are not compared, as with `--redact`. A report that does not parse
makes `New` return a `*ConfigError` of kind `ConfigLoad`, whose message
gives the line and column and quotes nothing of the report.

The package differs from the command in three ways. A report that does
not parse makes `New` fail, while the command logs an error and scans
without the baseline. The package has no size limit for a baseline, since
you hold its bytes already; the command reads at most 256 MiB. And the
package never scans commits, so an ignore file entry with a commit,
`commit:file:rule:line`, never matches.

```go
report, err := os.ReadFile("rustleaks-baseline.json")
if errors.Is(err, os.ErrNotExist) {
	report = []byte("[]")
} else if err != nil {
	log.Fatal(err)
}
engine, err := rustleaks.New(rustleaks.WithBaseline(report))
```

### Log findings without the secret

A `Finding` holds the secret, but its `String`, `GoString`, `Format`,
`LogValue` and `MarshalJSON` methods leave it out. Log the finding itself:

```go
for _, f := range result.Findings {
	logger.Warn("secret found", "finding", f)
	// json.Marshal writes every field except Secret, Match and Line.
	data, err := json.Marshal(f)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(strings.Contains(string(data), secret))
}
```

With the `slog` JSON handler this logs
`"finding":{"rule_id":"aws-access-token","path":"src/app.go","start_line":1,...}`
and prints `false`. See [Safe logging](#safe-logging).

### Mask the secret

`WithRedaction(100)` replaces each secret with `REDACTED` in `Secret`,
`Match` and `Line`, also in the `Required` findings. `Line` hides every
secret that the scan reports on that line, not only the finding's own, and
the encoded text of a secret found in decoded text. Lower values keep the start of each secret, so use 100 for
text that leaves the machine.

```go
engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"), rustleaks.WithRedaction(100))
```

### Mask secrets in the input

`RedactText(input, findings, percent)` returns a copy of the scanned input
with the secret of each finding and of each of its `Required` findings
masked where it is. It masks them as `WithRedaction` masks `Line`: 100
gives `REDACTED`, and lower values keep the start of each secret.

```go
masked, err := rustleaks.RedactText(input, result.Findings, percent)
if err != nil {
	log.Fatal(err)
}
fmt.Print(string(masked))
```

At 100 this prints `string AWSToken = "REDACTED";`. Pass the input and the
findings of the same scan. A finding without an exact `SecretRange`, such as
one in decoded text, is masked in the span of its lines and columns, the
encoded text, with `REDACTED` at any percent. Ranges that overlap or touch
are masked as one, and below 100 no part of a later secret in them is shown.
`percent` must be from 1 to 100; other values return an error that wraps
`ErrInvalidOption`. Use 100 to hide every secret completely.

### Remove secrets from the input

To replace secrets in another way, use the byte ranges, not lines and
columns, and only when `OK` is true:

```go
// Remove each secret from the input with its byte range. Work from the
// end, so earlier ranges stay valid.
cleaned := input
for _, f := range slices.Backward(result.Findings) {
	if r := f.SecretRange; r.OK {
		cleaned = cleaned[:r.Start] + "<removed>" + cleaned[r.End:]
	}
}
```

### Scan from many goroutines

One engine serves many goroutines:

```go
counts := make([]int, len(inputs))
var wg sync.WaitGroup
for i, input := range inputs {
	wg.Go(func() {
		result, err := engine.ScanString(context.Background(), input)
		if err != nil {
			log.Fatal(err)
		}
		counts[i] = len(result.Findings)
	})
}
wg.Wait()
```

### Handle each error

```go
var configErr *rustleaks.ConfigError
var incomplete *rustleaks.IncompleteError
var libraryErr *rustleaks.LibraryError
switch {
case err == nil:
	fmt.Println("the scan finished")
case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
	fmt.Println("the context stopped the scan")
case errors.As(err, &incomplete) && incomplete.Termination == rustleaks.TerminationBudget:
	fmt.Println("a budget stopped the scan:", incomplete.Budget)
case errors.As(err, &incomplete):
	fmt.Println("the library stopped the scan:", incomplete.Termination)
case errors.Is(err, rustleaks.ErrInputTooLarge):
	fmt.Println("the input is over the limit")
case errors.Is(err, rustleaks.ErrClosed):
	fmt.Println("the engine is closed")
case errors.As(err, &configErr):
	fmt.Println("the configuration failed:", configErr.Kind)
case errors.As(err, &libraryErr):
	fmt.Println("the native library failed:", libraryErr.Kind)
case errors.Is(err, rustleaks.ErrInvalidOption):
	fmt.Println("an option is wrong:", err)
default:
	fmt.Println("the call failed:", err)
}
```

## Rules

`New()` with no options uses every
[built-in rule](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/built-in-rules.md),
the same rules as the `rustleaks` command.

| Option | Result |
| --- | --- |
| `WithRules(ids...)` | Keeps only the named rules for findings, like `--enable-rule`. A rule that a kept rule needs through `[[rules.required]]` stays, but does not report findings. |
| `WithConfig(toml)` | Uses your configuration, in the Gitleaks format described in [Configuration](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/configuration.md), instead of the built-in rules. |
| `WithConfig(toml)` with `[extend] useDefault = true` | Keeps every built-in rule and adds yours. |

A configuration with `[extend] path = "..."` fails with a `*ConfigError`,
because the package reads no files. An empty configuration builds an
engine with no rules, which finds nothing. `WithRules` also works with
`WithConfig`. `Engine.Rules()` lists the rules that can report findings, in
report order, with their ID, description, tags and keywords.

A new version of the package can change a built-in rule, such as its regex,
entropy, keywords or allowlists, without changing its ID. To notice such a
change when you upgrade, record the SHA-256 of the built-in rules in a test
and compare it on each run:

```go
digest, err := rustleaks.BuiltinRulesSHA256()
```

The digest changes only when the text of a built-in rule changes. When it
differs, read the Default rule changes of each version since the one you
recorded in the
[changelog](https://github.com/joshgarnett/rustleaks/blob/main/CHANGELOG.md).

## Options and defaults

`New` takes engine options. `ScanString` and `ScanBytes` take scan options.
The detection options work in both places: on `New` they set the engine
default, and on a scan they change that scan only.

| Option | Where | Default | Meaning |
| --- | --- | --- | --- |
| `WithWorkers(n)` | `New` | One per CPU the process can use, up to 12 | How many scans run at once. At most 256. |
| `WithMaxInputBytes(n)` | `New` | 10,000,000 | The largest input, inclusive. `rustleaks.Unlimited` turns it off. `Engine.MaxInputBytes()` returns it. |
| `WithIgnoreFile(contents)` | `New` | None | Leaves out the findings whose fingerprints an ignore file names. Several add up. See [Leave out findings with an ignore file or a baseline](#leave-out-findings-with-an-ignore-file-or-a-baseline). |
| `WithBaseline(report)` | `New` | None | Leaves out the findings that a JSON report holds. |
| `WithPath(path)` | Scan | None | The path of the content, any bytes up to 32,768. Findings report it, and rule path patterns test it. An empty path means no path. On Windows, rule path patterns test a path with `\` separators both as given and with `/` separators. |
| `WithDecodeDepth(n)` | Both | 0, no decoding | How many levels of base64, hex, percent-encoded and Unicode-escaped text to decode. |
| `WithBase64Mode(mode)` | Both | `Base64Compatible` | `Base64Extended` also decodes padded URL-safe and unpadded standard base64. See [Decoding](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/configuration.md#decoding). |
| `WithAllowComments(honor)` | Both | `true` | Whether a `rustleaks:allow` or `gitleaks:allow` comment hides the findings on its line. |
| `WithRedaction(percent)` | Both | 0, no masking | Masks part of each secret in `Secret`, `Match` and `Line`. 100 gives `REDACTED` and hides every reported secret. |
| `WithBudget(kind, limit)` | Both | Only `BudgetFindingRecords`, 100,000 finding records | Limits one kind of scan work. See [Budgets](#budgets). |

Three defaults differ from the `rustleaks` command:

- The decode depth is 0. The command decodes 5 levels. Use
  `WithDecodeDepth(5)` to decode as the command does.
- An input longer than 10,000,000 bytes is an `*InputTooLargeError`. The
  command has no such limit; it reads files in parts. Use
  `WithMaxInputBytes` to change it.
- A scan stops with an `*IncompleteError` after 100,000 finding records. The
  command sets no finding record limit. Use
  `WithBudget(rustleaks.BudgetFindingRecords, n)` to change it.

Allow comments are honored, as in the command. When you scan content that
other people write, use `WithAllowComments(false)`; see
[Scan content that other people write](#scan-content-that-other-people-write).

A bad option value, such as a negative decode depth or a path longer than
32,768 bytes, makes `New` or the scan return an error before the library
runs.

### Budgets

| Kind | Limits |
| --- | --- |
| `BudgetDecodedBytes` | Bytes that the decoder produces. |
| `BudgetWorkUnits` | Detection steps. A work unit has no fixed time cost, and the count for one input can change between releases. |
| `BudgetFindingRecords` | Finding records. The engine counts a record for each candidate finding before its final filters, so a scan can stop with fewer findings than the limit. The default is 100,000. |
| `BudgetFindingPayloadBytes` | The total length of the text of every finding record. A line that several findings share counts once for each finding. It is not a memory limit. |
| `BudgetCollectedSpans` | Candidate matches collected. A finite limit turns off a faster search path for some rules. |
| `BudgetNormalizationBytes` | Bytes produced when text is normalized for matching. |

Each kind is a `BudgetKind`, and each limit includes its value.
`rustleaks.Unlimited` turns a budget off. A scan that runs out returns an
`*IncompleteError` and no findings:

```go
result, err := engine.ScanString(context.Background(), input)
var incomplete *rustleaks.IncompleteError
if errors.As(err, &incomplete) {
	// A stopped scan returns no findings.
	fmt.Println(len(result.Findings), incomplete.Termination, incomplete.Budget, incomplete.Limit)
}
```

A scan that finishes reports what it used in `Result.Usage`, so you can
choose budgets from real inputs.

A budget applies to one scan; if you split one file into many scans, add
your own total limits. See [Scan
budgets](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/resource-limits.md#scan-budgets)
for what each budget counts and how budgets behave in the engine.

## Errors

| Error | When |
| --- | --- |
| `*ConfigError` | `New` could not load the configuration or the `WithBaseline` report (`ConfigLoad`), or a rule ID does not exist or `WithRules` names more than 4,096 IDs (`ConfigRuleSelection`). `Kind` is a `ConfigErrorKind`. `Message` is the full message from the engine and can quote configuration text, but never the baseline. |
| `*IncompleteError` | A scan stopped early. `Termination` says why: `TerminationCancelled`, `TerminationDeadline`, `TerminationBudget` or `TerminationOther`. For a budget, `Budget`, `Limit`, `Consumed` and `Requested` say which budget ran out, its limit, what the scan used and what the next step asked for. `Usage` is what the scan used. |
| `*InputTooLargeError` | The input is longer than the input limit. `Size` is the input length and `Limit` the limit, both in bytes. It wraps `ErrInputTooLarge`, so `errors.Is(err, rustleaks.ErrInputTooLarge)` is true. |
| `ErrClosed` | The engine is closed, or the process is a child that a fork made from a process with engines. |
| `ErrInvalidOption` | An option has a bad value, such as a negative decode depth, a path over 32,768 bytes or a `RedactText` percent outside 1 to 100. `New`, the scan or `RedactText` returns it before the library runs. The message names the option and the value. |
| `*LibraryError` | The native library failed. `Kind`, a `LibraryErrorKind`, says how: `LibraryLoad` (it could not be found, extracted or loaded, or lacks an export), `LibraryVersion` (its version or ABI number differs from the package), `LibraryEngine` (it could not build or use an engine, for example because a thread could not start) or `LibraryPanic` (it caught an internal panic). |

A `*LibraryError` of kind `LibraryLoad` or `LibraryVersion` comes from the
first call that loads the library, and the next call tries to load it
again.

A scan stopped by its context gives an error where
`errors.Is(err, context.Canceled)` or
`errors.Is(err, context.DeadlineExceeded)` is true. A `nil` context is an
error. Error messages never include the scanned input.

A scan checks, in this order, its options and context, the input size,
whether the engine is closed, and whether the context is cancelled or past
its deadline. It returns the first error it finds, and only then waits for
a worker.

A scan that returns an error returns a zero `Result`, with no findings.
Partial findings are not a full result.

## Concurrency and Close

An `Engine` is safe for concurrent use. Up to `Workers()` scans run at once;
other callers wait for a free worker, and the wait ends when their context
ends.

`Close` stops new scans and frees the engine after the running scans return.
It does not cancel them. Scans that wait for a worker when `Close` starts
return `ErrClosed`. You can call `Close` many times and from many
goroutines, and every call returns after the engine is freed. `Rules` keeps
working after `Close`. If you drop an engine without closing it, the garbage
collector frees it eventually, but call `Close` to free it at a known time.

The library builds each engine on a thread of its own and runs scans on one
thread per worker, each with an 8 MiB stack, so goroutines with small stacks
can call it. In a process that limits threads, starting them can fail, and
`New` returns a `*LibraryError` of kind `LibraryEngine`.

## Deadlines and cancellation

The package passes a context's deadline to the library, and cancelling the
context sets a flag that the library checks between steps. Cancellation is
not immediate: one pattern search cannot be interrupted. A scan never
returns while the library still reads the input. If the library finishes
the scan, the findings are returned even if the deadline passed after its
last check. A context that can never end, such as `context.Background()`,
never stops a scan.

## Findings

| Field | Meaning |
| --- | --- |
| `RuleID`, `Description`, `Tags` | The rule that matched. Tags include decoding tags, such as `decoded:base64`, for findings in decoded text. |
| `Secret`, `Match` | The secret, and the full text the rule matched. |
| `Line` | The source line that holds the match. See the exception below. |
| `StartLine`, `EndLine`, `StartColumn`, `EndColumn` | The position of the match, with the same values as the `rustleaks` report fields. |
| `LastLine`, `LastColumn` | The line and column of the last byte of the match. They equal `EndLine` and `EndColumn`, except for a match that crosses the last line break of the input: the reports give it the start line as `EndLine` and 0 as `EndColumn`. |
| `Fingerprint` | The fingerprint that the command reports and that ignore files name: the path, the rule ID and the start line joined with `:`, such as `src/app.go:aws-access-token:1`, or `:aws-access-token:1` without a path. On Windows each `\` of the path is `/`. It holds no secret. |
| `SecretRange`, `MatchRange` | Byte offsets into the input, from `Start` up to `End`. `OK` is false when no exact range exists, for example for decoded text. |
| `Entropy` | Shannon entropy of the secret. |
| `Path` | The path given with `WithPath`. |
| `Required` | The required findings of a rule with `[[rules.required]]`, in order. See below. |

Lines and columns follow
[Line and column numbers](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/reports.md#line-and-column-numbers):
lines count from 1, and columns count bytes from 1 on the first line and
from 2 on every later line. A rule that matches only a path, such as
`pkcs12-file`, reports line and column 0, and reports a finding even for
empty content. On every line after the first, `Line` starts with the line
break that ends the line before it.

Use `SecretRange` and `MatchRange`, not lines and columns, if you change the
scanned bytes. Do not guess a range whose `OK` is false.

Findings of one scan whose lines are equal and shorter than 4,096 bytes
share one `Line` string, and findings on one longer line usually do too,
so many findings on one long line do not copy it many times.

A rule with `[[rules.required]]` reports a finding only when the rules it
needs match nearby. Their matches are in `Required`, as `RequiredFinding`
values with `RuleID`, `Secret`, `Match`, `Line`, the six position fields,
`SecretRange` and `MatchRange`, which mean what they mean in a `Finding`.
These required rules report no findings of their own, but their secrets
can be real secrets. For example, a `rustleaks.association.aws-session-token`
finding holds the AWS access key and secret access key in `Required`.
`WithRedaction` and `RedactText` mask these secrets too. `Required` is nil
for other findings.

## Safe logging

Findings hold secret bytes. The `String`, `GoString`, `Format`, `LogValue`
and `MarshalJSON` methods of `Finding` leave out `Secret`, `Match` and
`Line`. So `fmt` (`%v`, `%+v`, `%#v`, `%s`), `slog` with the text or JSON
handler, and `json.Marshal` never write the secret. That holds for one
finding, a pointer to one, the `[]Finding` that a scan returns, and
findings in maps and in exported struct fields. A `RequiredFinding` has the
same methods, and the JSON form of a `Finding` holds its `Required` list
without their `Secret`, `Match` and `Line`.

The JSON form has every other field, under the Go field names. To store or
send the secret, match or line, copy them into a type of your own.

`fmt` cannot call the methods of a `Finding` stored in an unexported field
of your own struct, and prints its fields, including the secret.

`WithRedaction(100)` masks the findings that a scan returns. `Secret`
holds `REDACTED`. `Match` holds `REDACTED` in place of every secret that
the scan reports in it and of each copy of the finding's own secret.
`Line` holds `REDACTED` in place of every secret that the scan reports on
that line. `Secret` and `Line` are then safe to
log. `Match` can hold more of a credential than its secret. Below 100 each
field keeps the start of each secret. `RedactText` masks the secrets in a
copy of the input; see [Mask secrets in the
input](#mask-secrets-in-the-input). The package does not erase inputs or
findings from memory.

## Windows library

On Windows you install nothing else. The platform module embeds the Rust
DLL, and the package writes it once to the user cache folder and loads it
from there. The package looks for the DLL in this order:

1. The absolute path given to `rustleaks.SetLibraryPath`, called before the
   first `New`.
2. The absolute path in the `RUSTLEAKS_LIBRARY_PATH` environment variable
   (`rustleaks.LibraryPathEnv`).
3. The DLL embedded in the platform module.

```go
if err := rustleaks.SetLibraryPath(`C:\Program Files\Example\rustleaks_ffi.dll`); err != nil {
	log.Fatal(err)
}
```

The package writes an embedded DLL once to
`<user cache folder>/rustleaks/<version>-<hash>/rustleaks_ffi.dll`, where the
user cache folder is the one `os.UserCacheDir` returns, `%LocalAppData%`.
The new folder inherits the access rules of that folder, which by default
give access only to the user, administrators and SYSTEM. The file is
read-only. The package checks the SHA-256 of the compressed bytes before it
writes them, and of the written file. A lock that the system releases when
its process ends keeps two processes from writing the file at once.

Before it loads the DLL, the package opens the file so that other handles
can only read it, checks the SHA-256 of an embedded DLL again, and keeps the
file open until the load returns. No other process can change the file
between the check and the load.

The DLL is loaded by absolute path, with only System32 searched for the
DLLs it needs, and is never unloaded. Load failures, including a DLL of
another version, return a `*LibraryError`.

On Linux and macOS the library is linked into the program, and
`SetLibraryPath` and `RUSTLEAKS_LIBRARY_PATH` are not used.

## Troubleshooting

| Message | Cause and fix |
| --- | --- |
| `undefined: rustleaks_needs_cgo_on_linux_and_macos_set_CGO_ENABLED_1` | cgo is off. Set `CGO_ENABLED=1` and install a C compiler. Go turns cgo off when it finds no C compiler and when it cross-compiles. |
| `cgo: C compiler "gcc" not found` | Install a C compiler: `build-essential` on Debian and Ubuntu, `build-base` on Alpine, the Xcode Command Line Tools on macOS. |
| `#error "rustleaks-go: the C library is not glibc. On musl, such as Alpine Linux, build with -tags musl."` | The C compiler uses musl. Build with `-tags musl`. |
| `#error "rustleaks-go: -tags musl selects the musl library, but the C library is glibc. Build without -tags musl."` | Build without `-tags musl`, or with a C compiler for musl. |
| `fatal error: 'stdlib.h' file not found` (macOS) | The C compiler cannot find the macOS SDK. Install the Command Line Tools with `xcode-select --install`. If you set `CC` to a compiler other than `/usr/bin/clang`, also set `SDKROOT="$(xcrun --show-sdk-path)"`. |
| `*LibraryError` of kind `LibraryLoad` on Windows | The DLL could not be written to or loaded from the user cache folder. See [Windows library](#windows-library). |
| `*LibraryError` of kind `LibraryVersion` | A DLL set with `SetLibraryPath` or `RUSTLEAKS_LIBRARY_PATH` is from another version. |

## Rules for correct use

- Build one `Engine` and reuse it.
- Call `Close` when you are done with an engine.
- An error means no findings. Do not use the `Result` of a call that
  returned an error.
- For content you do not control, pass a context with a deadline and use
  `WithAllowComments(false)`.
- Defaults differ from the command: decode depth 0, a 10,000,000 byte input
  limit and 100,000 finding records.
- Do not log `Secret`, `Match` or `Line`. Log the `Finding` itself.
- Use `SecretRange` and `MatchRange` only when `OK` is true.
- Linux and macOS need `CGO_ENABLED=1`. musl needs `-tags musl`.

## Versions

The module version is the Rustleaks version. The native library must have
the same version as the package, or `New` returns a `*LibraryError` of kind
`LibraryVersion`. The [changelog](https://github.com/joshgarnett/rustleaks/blob/main/CHANGELOG.md)
lists the changes of each version.

## Contributing

Open issues and pull requests in
[joshgarnett/rustleaks](https://github.com/joshgarnett/rustleaks) and
follow its
[CONTRIBUTING.md](https://github.com/joshgarnett/rustleaks/blob/main/CONTRIBUTING.md).
Report security problems as its
[security policy](https://github.com/joshgarnett/rustleaks/blob/main/SECURITY.md)
describes.

## License

The package is under the MIT license; see `LICENSE` and `NOTICE`. Each
`lib/` module has the same two files and `THIRD_PARTY_NOTICES.txt`. That
file lists the third-party components of the module's native library, such
as the Rust crates, the Rust standard library and, on Windows, the
Microsoft C runtime, with their license and notice texts. Those texts
include the Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD and Unicode
licenses. A program that you distribute with the package contains the
native library of its system, so include that module's notices with it.
`go mod vendor` copies `THIRD_PARTY_NOTICES.txt` into `vendor/`.
