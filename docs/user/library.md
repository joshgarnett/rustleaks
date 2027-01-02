# Using rustleaks-core

This guide is for Rust developers who want to scan bytes for secrets inside
their own program. It covers the `rustleaks-core` library: building an
engine, scanning, limits, findings, ignore files and baselines, and choosing
rule files.

The full API reference is on [docs.rs](https://docs.rs/rustleaks-core).
To scan from Go, Python or Node.js, see [Using the Go package](go.md),
[Using Rustleaks from Python](python.md) or [Using Rustleaks from
Node.js](node.md).

## Add the library

```sh
cargo add rustleaks-core
```

`rustleaks-core` needs Rust 1.97 or later. It has no optional features.
The [crate README](../../crates/rustleaks-core/README.md) says which
releases can change the API.

`cargo add` picks the newest stable release and accepts its later patch
releases. Cargo does not pick a pre-release, such as 0.3.0-alpha.3, unless
you name it. To use a pre-release, or to pin the exact version, add it with
`=`:

```sh
cargo add rustleaks-core@=0.4.0
```

The file, archive and Git readers and the report writers of the
`rustleaks` command are not published crates.

## What the library does and does not do

The engine takes bytes that you give it and returns findings. It does not read
files, run Git, read environment variables, write logs or need an async
runtime. It can start and join a helper thread with a 32 MiB stack to compile a
complex regular expression. Other patterns compile on the
thread that loads the configuration or runs the first search, so do not
scan on a thread with a very small stack. Only two helpers read files, and
only when you call them: `Baseline::load` and `FileSystemResolver`.
An `Engine` can be shared between threads (`Send + Sync`). Build it once and
reuse it: construction prepares rule matchers and indexes, and some
matchers finish compiling on their first search.

## A first scan

This example loads every built-in rule and scans one byte string. The value is
synthetic test data, not a credential. The `rustleaks:allow` comment is
outside the scanned bytes and does not change the result.

```rust
use std::sync::atomic::AtomicBool;
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{Fragment, ScanOptions};
use rustleaks_core::{Engine, ScanBudget, ScanControl};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ConfigLoader::new().load_default()?;
    let engine = Engine::new(config)?;
    let input = b"string AWSToken = \"AKIALALEMEL33243OLIB\";"; // rustleaks:allow
    // Set this flag from another thread to stop the scan.
    let cancelled = AtomicBool::new(false);
    let control = ScanControl::cancellable(&cancelled).with_budget(
        ScanBudget::unlimited()
            .max_work_units(10_000)
            .max_finding_records(100),
    );
    let outcome = engine.scan_fragment_controlled(
        &Fragment::new(input),
        &ScanOptions::default(),
        &control,
    );

    assert!(outcome.is_complete());
    assert_eq!(outcome.findings()[0].rule_id().as_str()?, "aws-access-token");
    Ok(())
}
```

## Building an engine

`ConfigLoader` turns TOML into a `CompiledConfig`. `Engine::new(config)`
then builds the engine. It fails with `EngineError` only when the keyword
prefilter cannot be built.

| Call | Result |
| --- | --- |
| `ConfigLoader::new().load_default()` | Every [built-in rule](built-in-rules.md), the same rules as the CLI. |
| `ConfigLoader::new().load_toml(text)` | Your own configuration. It uses the Gitleaks format described in [Configuration](configuration.md). A configuration with no rules, such as empty text, loads without an error, and an engine built from it reports nothing. |
| `CompiledConfig::select_rules(ids)` | A copy that keeps only the named rules, like `--enable-rule`. A rule that a kept rule needs through `[[rules.required]]` stays, but does not report findings. |

A configuration can use `[extend] useDefault = true` to build on the
built-in rules. A configuration with `[extend] path = "..."` needs file
access, which the loader does not have by default. If `config/base.toml`
contains your base configuration, give the loader a resolver:

```rust,no_run
use rustleaks_core::config::{ConfigLoader, FileSystemResolver};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let loader = ConfigLoader::new()
        .with_resolver(FileSystemResolver::with_base_directory("config"));
    let config = loader.load_toml("[extend]\npath = \"base.toml\"\n")?;
    let engine = rustleaks_core::Engine::new(config)?;
    Ok(())
}
```

`FileSystemResolver` reads a relative `extend.path` from the folder of the
configuration that names it, when that configuration came from a file. Load a
file with `load_toml_at(text, Some(ConfigOrigin::Path(path)))` to give it that
folder. For text without a file path, the resolver uses the folder set with
`FileSystemResolver::with_base_directory`, or the process working folder when
you use `FileSystemResolver::new()`. It accepts files of at most 16 MiB,
reading at most one extra byte to detect a larger file, which fails with
`ConfigError::Resolve`. `VirtualResolver` serves base configurations from
memory instead.

The CLI is different: it reads a relative `extend.path` from the current
working folder.

A `ConfigError::Parse` error holds a `config::TomlError`. Its `line()` and
`column()` give the 1-based place of the error in the text that failed,
also for a file read through `[extend]`, and its `message()` gives the
error without the quoted text. The `Display` text of a parse or decode
error can quote the configuration. A `ConfigError::Decode` error has no
line or column.

`ConfigLoader::parse_toml` and the `load_*` methods reject a key that the
format does not have with `ConfigError::UnknownKey`, which names the table,
with the rule ID for a rule table, and the key, but not the key's value.
Loading also rejects values that turn detection
off without a sign, such as an empty keyword; [Values that fail to
load](configuration.md#values-that-fail-to-load) lists them. These checks
apply to the configurations you give the loader and to the `RawConfig`
values you compile, not to the built-in rules.

To build a configuration in code, start from `RawConfig::default()` and
set its fields, then pass it to `ConfigLoader::compile`. `RawConfig`,
`RuleSpec`, `AllowlistSpec` and the other raw configuration types are
`#[non_exhaustive]`, so a new configuration key is not a breaking change:
create them with `default()`, not with a struct expression. The same holds
for matching on `RegexTarget`, `SuppressionReason` and `AddOutcome`, which
can get new variants.

`minVersion` in a configuration names a Gitleaks version. The loader ignores
it unless you set a current version. To check it as the CLI does, call
`ConfigLoader::new().with_current_version("8.30.0")?`: 8.30.0 is the Gitleaks
version whose configuration format Rustleaks reads. The call fails if the
version you give is not valid. With a version set, invalid `minVersion`
values are errors and `CompiledConfig::requires_newer_version()` tells you
whether the configuration asks for a newer version.

`CompiledConfig::warnings()` lists the settings that `[extend]` ignores,
such as a `disabledRules` ID that names no rule of the base. [Extending a
configuration](configuration.md#extending-a-configuration) describes each
kind. Each `ConfigWarning` gives its `kind()`, the `rule_id()` and the
`origin()` of the file with the setting, and its `Display` text says what
to do. At most `CompiledConfig::MAX_WARNINGS` (100) are kept, and
`CompiledConfig::warnings_omitted()` counts the others. The loader logs
nothing. The CLI logs each warning.

## Scanning bytes

`Fragment` holds the bytes to scan and optional source details:

```rust
use rustleaks_core::model::{Fragment, ScanOptions};

fn main() {
    let fragment = Fragment::builder(b"token = \"value\"\n")
        .file_path("config/app.env")
        .build();
    let options = ScanOptions::builder().decode_depth(5).build();
    let _ = (fragment, options);
}
```

| Builder method | Meaning |
| --- | --- |
| `file_path` | The path reported in `Finding::file`. Path rules and path allowlists test this value. Pass a `ByteText::from_shared` value to have every finding of the fragment share it instead of holding its own copy. |
| `start_line` | The line number of the first line. The default is 1, which numbers lines like the CLI. A finding of a rule that has only a `path` pattern has line 0. |
| `commit`, `commit_metadata` | Git details reported in findings. |
| `symlink_file` | The link path for a file reached through a symbolic link. |
| `windows_file_path` | The original Windows spelling of the path, with `\` separators. Rule `path` patterns also test this value. It is not reported. |

`ScanOptions` controls detection. Build it with `ScanOptions::builder()`:

| Option | Default in the library | Default in the CLI |
| --- | --- | --- |
| `decode_depth` | 0, no decoding | 5 |
| `base64_mode` | `Base64Mode::Compatible` | `compatible` |
| `max_target_bytes` | `None`, no limit | No limit |
| `redaction_percent` | 0 | 0, 100 with `--redact`, or N with `--redact=N` |
| `allow_comments` | `true` | `true` |
| `keep_lines` | `true` | `true` only for a `template` report |

Set `decode_depth(5)` to decode encoded text the way the CLI does.
`max_target_bytes` skips content-rule matching for a fragment larger than
the limit; path-only rules remain eligible. It is not a budget, and the
outcome is still complete. `ScanOutcome::content_skipped()` returns `true`
when a content rule skipped the fragment, or a decoded pass of it, this
way. It is `false` when no content rule reached the size check, for
example because the content holds none of their keywords.

`keep_lines(false)` leaves `Finding::line` and the line of each required
finding empty. Use it when nothing reads the line. A finding on a long line,
such as minified code, otherwise holds a copy of that line, up to a whole
fragment. Detection, allow markers and budgets still use the line, so the
findings and the budget use stay the same.

## Budgets and cancellation

`Engine::scan_fragment` has no aggregate scan budget or cancellation; it
still applies `ScanOptions`. For untrusted input, use
`Engine::scan_fragment_controlled` with a `ScanControl`:

- `ScanControl::unlimited()` has no cancellation.
- `ScanControl::cancellable(&flag)` takes an `AtomicBool`, any
  `Fn() -> bool + Send + Sync`, or your own `ScanCancellation` type. The
  engine checks it between steps. If your type only reads a flag, return
  `true` from `ScanCancellation::reads_state_only`, as `AtomicBool` does,
  and the engine checks it less often.
- `.with_budget(ScanBudget::unlimited().max_...(n))` adds limits. The
  budgets are `max_decoded_bytes`, `max_work_units`, `max_finding_records`,
  `max_finding_payload_bytes`, `max_collected_spans` and
  `max_normalization_bytes`. [Scan budgets](resource-limits.md#scan-budgets)
  says what each one counts.

When a budget runs out or the flag is set, the scan stops early:

```rust
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{Fragment, ScanOptions};
use rustleaks_core::{Engine, ScanBudget, ScanControl, ScanTermination};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::new(ConfigLoader::new().load_default()?)?;
    let control = ScanControl::unlimited()
        .with_budget(ScanBudget::unlimited().max_work_units(0));
    let outcome = engine.scan_fragment_controlled(
        &Fragment::new(b"string AWSToken = \"AKIALALEMEL33243OLIB\";"), // rustleaks:allow
        &ScanOptions::default(),
        &control,
    );

    assert!(!outcome.is_complete());
    match outcome.termination() {
        Some(ScanTermination::BudgetExceeded { kind, limit, consumed, requested }) => {
            println!("{kind}: limit {limit}, used {consumed}, asked for {requested}");
        }
        Some(ScanTermination::Cancelled) => println!("cancelled"),
        _ => {}
    }
    Ok(())
}
```

Every budget is optional and includes its value. When a budget runs out,
`termination()` says which budget ran out, with the limit, the amount used and
the amount asked for. A partial outcome keeps only the findings of rules that
finished. `ScanOutcome::usage()` reports what the scan used.

What your program must do:

- Check `is_complete()` before you treat a result as clean. Partial findings
  are not a full result. With `max_target_bytes`, also check
  `content_skipped()`.
- Budgets apply to one fragment. If you split one file or request into many
  fragments, add your own limits for the total bytes, findings, work and time.
- Cancellation is not immediate. The engine checks your cancellation flag
  between steps, and one pattern search cannot be interrupted. Use the flag
  to build your own time limit.
- Limit the size of each fragment before you scan it.
- Detection is synchronous. If you call it from an async runtime, run it on a
  blocking thread.
- Findings hold secret bytes. See [Reading findings](#reading-findings).

See [Resource limits](resource-limits.md) for the limits of the `rustleaks`
command.

## Scanning many fragments on threads

Each pattern needs search caches. Without help, every pattern keeps a shared
pool of caches that grows with the number of threads that search it and is
never freed. When one thread scans many fragments, give it a `ScanScratch`
and call `Engine::scan_fragment_with_scratch`:

```rust
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{Fragment, ScanOptions};
use rustleaks_core::{Engine, ScanControl, ScanScratch};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::new(ConfigLoader::new().load_default()?)?;
    let inputs: [&[u8]; 4] = [b"first", b"second", b"third", b"fourth"];
    std::thread::scope(|scope| {
        for pair in inputs.chunks(2) {
            let engine = &engine;
            scope.spawn(move || {
                // One scratch value for each thread.
                let mut scratch = ScanScratch::new();
                for input in pair {
                    let outcome = engine.scan_fragment_with_scratch(
                        &Fragment::new(*input),
                        &ScanOptions::default(),
                        &ScanControl::unlimited(),
                        &mut scratch,
                    );
                    assert!(outcome.is_complete());
                }
            });
        }
    });
    Ok(())
}
```

The scratch value keeps the caches of its thread and frees the least recently
used ones when their estimated size passes its limit: 16 MiB with
`ScanScratch::new`, or the value you give `ScanScratch::with_cache_limit`. A
smaller limit uses less memory and more CPU time. The result of each scan is
the same as without it. Use each scratch value on one thread at a time.

## Reading findings

`ScanOutcome::findings()` returns the findings. Text fields are `ByteText`,
which keeps the original bytes. Use `as_bytes()`, `as_str()` (fails on
invalid UTF-8) or `to_string_lossy()`.

| Method | Meaning |
| --- | --- |
| `rule_id()`, `description()` | The rule that matched. |
| `secret()`, `match_text()` | The secret, and the full text the rule matched. |
| `location()` | `start_line()`, `end_line()`, `start_column()` and `end_column()`, with the same values as the CLI report fields. `last_line()` and `last_column()` give where the match ends, also for a match whose `end_column()` is 0. See [Line and column numbers](reports.md#line-and-column-numbers). |
| `secret_range()`, `match_range()` | `FindingRange::Exact(ByteRange)` with exact byte offsets into the fragment, or `FindingRange::Unavailable` when no exact range exists, for example for decoded text. |
| `line()` | The source line that holds the match. On every line after the first, it starts with the line break that ends the line before it. |
| `file()`, `symlink_file()`, `commit()`, `author()`, `email()`, `date()`, `message()` | Values copied from the fragment. |
| `link()` | A web link to the finding. The engine leaves it empty. The CLI adds it for Git history scans. |
| `entropy()`, `tags()` | Shannon entropy of the secret, and rule and decoding tags. |
| `fingerprint()` | Empty until a session assigns it. See below. |
| `required_findings()` | Helper findings for rules with `[[rules.required]]`. |

Use the exact ranges, not line and column numbers, if you need to change the
scanned bytes. Do not guess a range that is `Unavailable`.

## Redacting or rewriting scanned text

If your program removes secrets from text before it stores or sends the text,
check these points:

- Allow comments are honored by default (`allow_comments` is `true`). A
  line with `rustleaks:allow` or `gitleaks:allow` gives no finding, so text
  that you did not write can hide its own secrets. Build the options with
  `ScanOptions::builder().allow_comments(false)` to ignore the comments.
- Some built-in rules need a file path as well as a match, such as
  `kubernetes-secret-yaml` (`.yaml` and `.yml` files) and
  `hashicorp-tf-password` (`.tf` and `.hcl` files). They find nothing in a
  fragment without a matching `file_path`.
- When a global path allowlist matches the fragment's path, such as
  `package-lock.json` or a path under `node_modules/`, the scan reads no
  content and the outcome is complete with no findings.
- A finding of a rule with `[[rules.required]]` also holds the values of the
  required rules in `required_findings()`. Each has its own
  `secret_range()`. Redact those ranges as well as the finding's own
  `secret_range()`.
- A secret range covers the secret, not always the whole credential text.
  For a `jwt-base64` token that a Base64 encoder wrapped at 60, 64 or 76
  bytes, the secret range and the match range cover the whole token again,
  from its first line to its last, line breaks included. A token wrapped at
  another width, or with indented lines, has ranges that end at its first
  line break, and its later lines are not part of the finding. Tokens on
  consecutive lines each get their own finding, unless the first line of a
  token holds fewer than 40 body bytes: then its match, which is also its
  secret, runs on over the next lines, tokens included. Redact the match
  range of any rule whose match can hold more of the credential than its
  secret.
- A finding in decoded text, with `decode_depth` above 0, has no exact
  range: its `secret_range()` is `FindingRange::Unavailable`, because the
  secret is not in the input as written. Its `location()` gives the line and
  columns of the encoded text. A rule that matches only a path has no range
  either.
- A partial outcome (`is_complete()` is `false`) holds only the findings of
  the rules that finished. It does not list every secret in the text.

The engine removes some findings that another finding repeats. A
`generic-api-key` finding with an exact range is removed only when another
rule's finding on the same line has an exact secret range that covers it. A
finding in decoded text is removed only by another finding in decoded text
whose location overlaps its own, as for a finding from the same encoded
value.
A finding that a [reviewed pair of rules](built-in-rules.md#findings-from-two-rules)
removes has the same range as the finding that is kept. So the exact ranges
of the reported findings also cover the removed findings. In decoded text a
pair removes a finding only when the kept finding holds the same secret,
has the same tags, starts on the same line and has an overlapping
location.

Findings keep secret bytes in memory and are not cleared when dropped. The
`Debug` output of a finding shows its rule ID, file path, location and byte
ranges, like the Go, Python and Node.js forms, and only the lengths of the
secret, the match, the line and the other source text. Findings and
fragments do not
implement `serde::Serialize`. Before you log findings or send them
elsewhere, mask them as this section says, or copy only the fields you need.

A scan with `redaction_percent` above 0 masks the fields of each finding:

- `secret()`: at 100 or more, `REDACTED`; below 100, the start of the
  secret and `...`.
- `match_text()`: for a finding with an exact match range, every secret of
  the scan's findings and of their required findings that overlaps the
  match is masked where it is, as in `line()`. Then every copy of the
  finding's own secret that is left is replaced in the same way as
  `secret()`; a match without an exact range, such as one in decoded text,
  has only this. The match can hold more of a credential than its secret,
  and other text.
- `line()`: every secret of the scan's findings, and of their required
  findings, that overlaps the line is masked where it is. Ranges are
  widened to whole UTF-8 characters, and ranges that overlap or touch are
  masked as one. Below 100, a masked range keeps at most the start of its
  first secret, cut back to a whole character and to the start of the next
  secret, so no part of a later secret is shown. A secret without an exact
  range, such as one in decoded text, is masked in the span of its location,
  the encoded text, with `REDACTED` at any percent. The findings that start
  on one line with the same line text share one masked copy of it.
- `required_findings()`: the secret of each is masked as the finding's
  secret is. Its `line()` masks every secret of the scan's findings and
  their required findings that overlaps the line, as the finding's
  `line()` does. Its `match_text()` is masked as the finding's
  `match_text()` is.

At 100, `secret()` and `line()` hold no part of a reported secret. Below 100
they keep the start of each secret. Use 100 for text that leaves the
machine.

`Finding::redacted(percent)`, called on one finding, masks its main secret
in `secret()`, `match_text()` and `line()` by value, and does not know the
other findings of the scan. The whole line of a finding in decoded text is
replaced with its masked secret. `Finding::without_detected_secrets()`
removes every detected secret, including the values of required findings.

To mask the secrets in the scanned text itself, call
`rustleaks_core::model::redact_text(content, first_line, findings, percent)`.
`content` and `first_line` are those of the scanned fragment, and `findings`
come from that scan. It returns a copy of `content` with every secret of the
findings and of their `required_findings()` masked by position, with the
rules of `line()` above. A finding without an exact range is masked in the
span of its location. Only when that span is not in `content` are its whole
lines masked, from its start line through its end line, without the line
break at the end. A finding of a rule that matches only a path masks
nothing. `percent` must be from 1 to 100; other values return
`RedactError::InvalidPercent`. Use 100 to hide every secret completely.

The Go, Python and Node.js packages have the same helper: `RedactText`,
`redact_text` and `redactText`. They give the same result for the same
findings, and they also mask the secrets of the required findings. Their
findings hold the required findings as `Required`, `required` and
`required`. With the packages' redaction option, the secrets of the
required findings are masked, as with `redaction_percent` in Rust.

## Sessions, ignore files and baselines

A session gives each finding its fingerprint and drops findings that an
ignore file or a baseline covers, as the CLI does.

```rust
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{Fragment, ScanOptions};
use rustleaks_core::session::{IgnoreSet, ScanSession, SessionPolicy};
use rustleaks_core::Engine;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::new(ConfigLoader::new().load_default()?)?;
    let parsed = IgnoreSet::parse(b"config/old.env:aws-access-token:1\n");
    assert!(parsed.issues.is_empty());
    let policy = SessionPolicy::builder().ignores(parsed.ignores).build();
    let mut session = ScanSession::new(policy);

    let fragment = Fragment::builder(b"string AWSToken = \"AKIALALEMEL33243OLIB\";") // rustleaks:allow
        .file_path("config/app.env")
        .build();
    let outcome = engine.scan_fragment(&fragment, &ScanOptions::default());
    assert!(outcome.is_complete());
    for finding in outcome.into_findings() {
        let added = session.add_finding(finding);
        assert!(added.is_accepted());
    }
    let findings = session.into_findings();
    assert_eq!(
        findings[0].fingerprint().as_str()?,
        "config/app.env:aws-access-token:1"
    );
    Ok(())
}
```

- `IgnoreSet::parse` reads `.rustleaksignore` and `.gitleaksignore`
  content, in the Gitleaks ignore file format. `IgnoreSet::extend` adds
  more files to the same set. See [Ignore files](configuration.md#ignore-files)
  for the format.
- `Baseline::load(path)` or `Baseline::from_json(bytes)` reads a JSON
  report. Add it with `SessionPolicyBuilder::baseline`. A report that does
  not parse gives `BaselineParseError::Json`, which holds a
  `BaselineJsonError` with the `line()` and `column()` of the error. Its
  `Display` text can quote a value of the report. The line and column
  numbers of each entry are `i64`, as in the report.
- If you scan with redaction, also call
  `SessionPolicyBuilder::redaction_percent` with the same value. Baselines then
  skip the match and secret when they compare findings.
- `add_finding` returns `AddOutcome::Accepted` or `AddOutcome::Suppressed`
  with the reason: `GlobalIgnore`, `CommitIgnore` or `Baseline`.
- To collect findings on several threads, create one `SessionBatch` for each
  thread with `ScanSession::new_batch`, and `merge` the batches into the
  session at the end.
- `session::global_fingerprint` and `session::qualified_fingerprint` build
  fingerprints without a session.
- `SessionPolicy::with_redaction_percent` gives a policy with the same
  ignore set and baseline and another redaction percent, and shares them.
  Use it when scans whose findings you collect separately use different
  redaction percents. `ScanSession::merge` refuses a batch of the other
  policy with `PolicyMismatch`.

The Go, Python and Node.js packages apply ignore files and a baseline in
the same way, with the same rules: `WithIgnoreFile` and `WithBaseline` in
Go, `ignore_files` and `baseline` in Python, and `ignoreFiles` and
`baseline` in Node.js. They take the file contents, and every scan of the
engine leaves out the findings that they cover. A scan with a redaction
percent above 0 compares baseline entries without the match and the
secret. Each finding of the packages has the fingerprint that
`qualified_fingerprint` gives, as `Fingerprint`, `fingerprint` and
`fingerprint`, and the last line and column of `Location`, as `LastLine`
and `LastColumn`, `last_line` and `last_column`, and `lastLine` and
`lastColumn`.

## Built-in rules

`ConfigLoader::new().load_default()` and `[extend] useDefault = true` give
every built-in rule, the same rules as the CLI. See [Built-in
rules](built-in-rules.md) for what they find. The Rustleaks rules compile the
first time a loader needs them, once for the loader and its clones, so a
configuration that does not extend the built-in rules does not pay for them.
Reuse the loader or the `CompiledConfig` instead of creating a new loader for
each scan.

To use only the [Gitleaks-based rules](built-in-rules.md#gitleaks-based-rules)
in `gitleaks.toml`, pass `config::GITLEAKS_RULES` to `with_default_config`.
Any text passed to `with_default_config` replaces all built-in rules, so the
Rustleaks rules are not added:

```rust
use rustleaks_core::config::{self, ConfigLoader};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let all = ConfigLoader::new().load_default()?;
    assert!(all.rule("rustleaks.groq-api-key").is_some());

    let gitleaks_based = ConfigLoader::new()
        .with_default_config(config::GITLEAKS_RULES)
        .load_default()?;
    assert!(gitleaks_based.rule("aws-access-token").is_some());
    assert!(gitleaks_based.rule("rustleaks.groq-api-key").is_none());
    Ok(())
}
```

`config::BUILTIN_RULES_SHA256` is the SHA-256 of the four built-in rule
files. It changes whenever the text of a built-in rule changes, so a test
that compares it with a recorded value notices a changed rule after an
upgrade. See [Changes between versions](built-in-rules.md#changes-between-versions).

### Choosing rule files

Most programs do not need this section. `load_default` already gives every
built-in rule.

The built-in rules are kept in four files: `gitleaks.toml`
(`config::GITLEAKS_RULES`) and three Rustleaks rule files. The Rustleaks
rule files use fields that only built-in rule files can use, such as
`[[overlaps]]`, so `ConfigLoader` rejects their text, and a configuration
of your own cannot use those fields. The library does not export their
text. To scan with some of the built-in rules, load the default and keep
the rules you want with `select_rules`:

```rust
use rustleaks_core::Engine;
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{Fragment, ScanOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let all = ConfigLoader::new().load_default()?;
    let selected = all.select_rules(["aws-access-token", "rustleaks.groq-api-key"])?;
    let engine = Engine::new(selected)?;
    let result = engine.scan_fragment(&Fragment::new(b"no secrets here"), &ScanOptions::default());
    assert!(result.is_complete());
    assert_eq!(engine.config().rules().len(), 2);
    Ok(())
}
```

A selected rule keeps the rules that its `[[rules.required]]` entries name,
as helpers that do not report.
