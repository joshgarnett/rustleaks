# Moving from Gitleaks

This guide is for people who use Gitleaks and want to switch to Rustleaks.
It lists what keeps working, the Rustleaks names to use in new setups, and
where Rustleaks behaves differently.

Rustleaks is an independent project. It started from Gitleaks commit
`b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b` (`v8.30.0-27-gb58d3f1`), but it is
not affiliated with or endorsed by Gitleaks and does not aim to give the same
output. See [NOTICE](../../NOTICE) for attribution.

## What keeps working

- **Configuration files.** A configuration written for Gitleaks 8.30.0 or
  earlier loads without changes, including `[extend]`, allowlists, required
  rules and `minVersion`, unless it has a value that turns detection off.
  See [Configuration values that fail to
  load](#configuration-values-that-fail-to-load) and
  [Configuration](configuration.md).
- **Ignore files and baselines.** `.gitleaksignore` files and JSON reports
  used as baselines work, with the same fingerprint format. See [Ignore
  files](configuration.md#ignore-files) and
  [Baselines](configuration.md#baselines).
- **Allow comments.** `gitleaks:allow` on a line hides its findings.
- **Reports.** JSON, CSV, JUnit, SARIF and template reports keep their
  fields. See [Reports](reports.md).
- **Columns.** Line and column numbers are counted as in Gitleaks 8.30.0
  (`b58d3f1`), so baselines made with that version match. See [Line and
  column numbers](reports.md#line-and-column-numbers).
- **Exit codes.** 0 for no findings, the `--exit-code` value for findings
  (1 by default), 1 for errors, and 126 for an unknown long flag or a long
  flag that the command does not accept. See [Exit
  codes](cli-reference.md#exit-codes).
- **Help and completion.** The `help` command and the `completion` command
  for bash, zsh, fish and PowerShell work. `completion` accepts
  `--no-descriptions` and ignores it.

These formats and names are part of Rustleaks and keep their meaning between
releases. Rustleaks does not follow later changes that Gitleaks makes to
them.

Help, usage, error wording, the banner, log and summary lines, and the order
of JSON keys and CSV columns can change between releases. Use exit codes and
report fields in scripts.

## Names to use

The Gitleaks names below are legacy names in Rustleaks. They keep working
with no warning, but new setups should use the Rustleaks names.

| Legacy name | Rustleaks name | When both are present |
| --- | --- | --- |
| `GITLEAKS_CONFIG` | `RUSTLEAKS_CONFIG` | The Rustleaks name wins. |
| `GITLEAKS_CONFIG_TOML` | `RUSTLEAKS_CONFIG_TOML` | The Rustleaks name wins. |
| `.gitleaks.toml` | `.rustleaks.toml` | The Rustleaks name wins. |
| `.gitleaksignore` | `.rustleaksignore` | Rustleaks reads both and uses all entries. |
| `gitleaks:allow` | `rustleaks:allow` | Either one hides findings on the line. |
| `--gitleaks-ignore-path` | `--rustleaks-ignore-path` | Same flag. |
| `--ignore-gitleaks-allow` | `--ignore-rustleaks-allow` | Same flag. |

`--no-color` and `completion --no-descriptions` are also accepted and have
no effect.

See [Configuration order](cli-reference.md#configuration-order) for the full
order of configuration sources.

## Commands

| Gitleaks | Rustleaks |
| --- | --- |
| `gitleaks git` or `gitleaks detect` | `rustleaks git` |
| `gitleaks dir` or `gitleaks detect --no-git` | `rustleaks dir` |
| `gitleaks stdin` | `rustleaks stdin` |
| `gitleaks protect --staged` | `rustleaks git --staged` |
| `gitleaks protect` | `rustleaks git --pre-commit` |

See [Using Rustleaks in CI and Git hooks](ci.md) for examples.

### Not supported

- The `detect` and `protect` commands.
- The `--diagnostics` and `--diagnostics-dir` flags.
- Colored output. The legacy `--no-color` flag is accepted and has no
  effect, because Rustleaks never prints color.
- Sprig and other helper functions in report templates. Rustleaks supports a
  small part of the Go template language. See
  [Templates](reports.md#templates).
- The optional Gitleaks `gore2regex` build. Rustleaks follows the standard Go
  regular expression behavior.

### Added in Rustleaks

- [Built-in rules](built-in-rules.md): Rustleaks rules for service provider
  tokens, connection strings and other secrets, used together with the
  Gitleaks-based rules.
- `--base64-mode extended`, which finds more Base64 text. See
  [Decoding](configuration.md#decoding).
- `--complete-profile`, which fails a scan that did not cover all of its
  input. See [Complete scanning](complete-scanning.md).
- `--scan-git-metadata` for `dir`, which also scans the text metadata files
  in `.git` folders. See [Git metadata](cli-reference.md#git-metadata).
- [The rustleaks-core library](library.md): the detection engine as a Rust
  crate, with budgets, cancellation and sessions.

## Version

`rustleaks version` and `rustleaks --version` print the Rustleaks version,
such as `0.2.0`, not a Gitleaks version. A configuration with a
`minVersion` newer than 8.30.0 still loads, but Rustleaks prints a warning,
because it may not support newer settings. A field that a newer Gitleaks
added fails to load, as an [unknown key](#configuration-values-that-fail-to-load).

## SARIF and JUnit reports

SARIF reports name the tool `rustleaks`, with the Rustleaks version as
`semanticVersion` and the Rustleaks repository as `informationUri`. JUnit
reports name the test suite `rustleaks`. Gitleaks uses `gitleaks`, `v8.0.0`
and the Gitleaks project page.

In SARIF, a finding of a rule that has only a `path` pattern, such as
`pkcs12-file`, has its region at line 1, column 1. Gitleaks writes line and
column 0, which SARIF does not allow. See [SARIF](reports.md#sarif).

GitHub code scanning tracks alerts by tool name, so it treats Rustleaks as a
new tool. Findings that already have alerts under `gitleaks` get new alerts
under `rustleaks` once, and alerts you dismissed must be dismissed again.

If a CI step looks for the `gitleaks` JUnit test suite, change it to
`rustleaks`.

## Errors that Rustleaks handles more strictly

In a few error cases, Rustleaks stops or fails where Gitleaks does not:

- `dir` and `stdin` reject extra path arguments.
- `--exit-code` must be a whole number from -2147483648 to 2147483647. Other
  values fail before the scan starts.
- When Git fails, for example because the folder is not a Git repository,
  the scan exits with 1. Rustleaks still writes the report if you asked for
  one.
- Rustleaks opens the report file only at the end of the scan. A scan that
  fails early does not create or empty the report file.
- A configuration file larger than 16 MiB fails to load, and the scan exits
  with 1. This includes a `.gitleaks.toml` in the scanned folder and each
  `[extend]` file. The largest built-in configuration is under 1 MiB.
- A rule `entropy` that is not a finite number, such as `inf`, `-inf`, `nan`
  or the string `"NaN"`, fails to load. Gitleaks loads it: `inf` then hides
  every finding of the rule, and `-inf` and `nan` check nothing.

### Configuration values that fail to load

Gitleaks accepts the values below, but they turn detection off without a
sign. Rustleaks stops with an error and exit code 1 when a configuration,
or a configuration that it extends, has one of them. The error names the
rule or allowlist and the value. See [Values that fail to
load](configuration.md#values-that-fail-to-load).

- **Unknown keys.** Gitleaks ignores a key it does not know, so `[[rule]]`
  for `[[rules]]` gives a configuration with no rules, and `secret_group`
  for `secretGroup` has no effect. Rustleaks rejects the key and suggests
  the key you probably meant. Both compare keys without case. Gitleaks
  also reads a key written with the Kelvin sign (U+212A) for `k`, the long
  s (U+017F) for `s` or the capital I with a dot (U+0130) for `i`;
  Rustleaks loads such a key and ignores it. To fix the error, use the
  suggested key, or delete the key.
- **Duplicate rule IDs.** When one file has two or more `[[rules]]`
  entries with the same ID, Gitleaks keeps the last one and drops the
  others without a sign. Its own test configuration
  `testdata/config/simple.toml` has two `google` rules, so the Google API
  key rule there never runs. Rustleaks rejects the file. Give each rule its
  own ID, or remove the entries you do not want. A rule with the ID of a
  rule in an `[extend]` base still changes that rule.
- **Only empty keywords.** `keywords = [""]`. In Rustleaks an empty
  keyword never matches, so a rule with only empty keywords never ran.
  Leave out `keywords` to run the rule on all input. An empty keyword
  beside one that is not empty loads.
- **`entropy` of 7.5 or more.** No secret reaches that entropy, so the rule
  never reports. Gitleaks's own test configuration
  `testdata/config/valid/extend_rule_override_entropy.toml` sets `999`. Use
  a value below 7, typically from 2 to 5, or `0` for no check.
- **Allowlist patterns that match everything.** A `regexes` or `paths`
  pattern such as `''`, `a*`, `(test|example|)` or `^` alone matches every
  value. Under the default `OR` condition, or under `AND` when every
  criterion of the allowlist has such a pattern, the allowlist hid every
  finding that it was checked against. Make the pattern more specific, or
  delete it. To turn off a rule, list its ID in `[extend] disabledRules`,
  or delete the rule from your own file. Such an allowlist with
  `targetRules` in an `[extend]` base fails too, because Rustleaks applies
  it, while Gitleaks drops it.
- **Negative `withinLines` or `withinColumns`.** A `[[rules.required]]`
  entry with a negative distance keeps its rule from ever reporting. Use
  `0` for the same line or column, or leave the field out to allow any
  distance.
- **`skipReport` rules that no rule requires.** A rule with
  `skipReport = true` that no other rule lists in `[[rules.required]]`
  never reports. To turn off a rule of a base configuration, list its ID in
  `[extend] disabledRules`. Delete such a rule from your own file.

## Findings that can differ

For the same input and configuration, Rustleaks and Gitleaks often report the
same findings, but Rustleaks does not promise it. These are the known
reasons for a difference:

- **More rules.** Without a configuration, and in a configuration with
  `[extend] useDefault = true`, Rustleaks also scans with its own rules,
  whose IDs start with `rustleaks.`. A scan that Gitleaks passes can then
  exit with code 1, and baselines and ignore files from Gitleaks do not
  cover these findings. See [Built-in rules](built-in-rules.md).
- **Allowlists in the Gitleaks-based rules.** The Gitleaks-based rules hide
  some values that are clearly not secrets, such as hex digests under hash
  names and published documentation examples. See [Gitleaks-based
  rules](built-in-rules.md#gitleaks-based-rules).
  To get the Gitleaks findings for these values, use the [Gitleaks default
  configuration](https://github.com/gitleaks/gitleaks/blob/b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b/config/gitleaks.toml)
  as your configuration.
- **Changed Gitleaks-based rules.** Rustleaks has changed some rules and
  allowlists that came from Gitleaks. They report secrets that Gitleaks
  misses, such as the second of two Azure client secrets separated by a
  space, or report the whole secret instead of a part of it. See
  [Gitleaks-based rules](built-in-rules.md#gitleaks-based-rules).
- **Generic findings next to other findings.** Gitleaks drops a finding of a
  rule with `generic` in its ID when another rule's match starts on the same
  line and its secret contains the generic secret, also when the generic
  secret is at another place on the line. Rustleaks drops it when the other
  secret covers the same bytes, also when the two matches start on
  different lines, such as a name on one line and its value on the next. It
  reports, for example, a password that repeats a token found earlier on
  the line.
- **The search after a match.** Gitleaks starts the search for the next
  match of a rule at the end of the previous match. Rustleaks also searches
  once from the previous match's secret, so a value after a quoted name that
  holds the rule's keyword, such as `["auth", "access_token", "<value>"]`,
  is found. See [Findings from two
  rules](built-in-rules.md#findings-from-two-rules).
- **Token endings.** Many Gitleaks-based token rules also report a token
  that is followed by punctuation such as `,`, `)`, `]`, `}`, `&` or `:`, by
  a period at the end of a sentence, or by a non-ASCII character. Gitleaks
  reports such a token only before a quote, a backtick, whitespace, a
  semicolon, a literal `\n` or `\r`, or the end of the input. See
  [Gitleaks-based rules](built-in-rules.md#gitleaks-based-rules).
- **GitHub token boundaries.** `github-pat`, `github-oauth`,
  `github-app-token` and `github-refresh-token` do not report a token that
  directly follows a letter, a digit or `_`, unless that character ends an
  escape such as `\n` or `%2F`. Gitleaks reports it. See [Gitleaks-based
  rules](built-in-rules.md#gitleaks-based-rules).
- **Base64.** `--base64-mode compatible`, the default, decodes Base64 as
  Gitleaks 8.30.0 did. `--base64-mode extended` can find secrets that
  Gitleaks misses.
- **Global allowlists under `AND`.** Gitleaks skips a file in a directory
  scan, without reading it, when its path matches the `paths` of a global
  allowlist, whatever the `condition` and the other fields are. Rustleaks
  skips it only when `paths` alone decides: under `OR`, or under `AND` with
  only `paths`. Otherwise it reads the file and hides only findings that
  match every field, so it can report findings that Gitleaks does not.
- **Git folders.** `dir` skips `.git` folders by default, as Gitleaks does.
  `--scan-git-metadata` also scans their text metadata files.
- **Targeted allowlists of a base.** Gitleaks applies a global allowlist
  with `targetRules` only from the configuration that you load, and drops
  one from a base that `[extend]` reads. Rustleaks applies it to the base
  rules that it names and that remain, as the base does on its own, so it
  can report fewer findings for such a configuration. See [Extending a
  configuration](configuration.md#extending-a-configuration).
- **Required rules.** When `--enable-rule` or `disabledRules` leaves out a
  rule that a remaining rule needs through `[[rules.required]]`, Rustleaks
  keeps the needed rule without reporting its findings, so the remaining
  rule still reports. Gitleaks then reports nothing for the remaining rule.
- **Git attributes.** When a repository's `.gitattributes` marks a text
  file as binary (`-diff` or `binary`), Gitleaks does not scan it in `git`
  history or `--staged` scans. Rustleaks scans it with Git 2.43 or later.
  When `.gitattributes` marks a file with a NUL byte as text (`diff`),
  Gitleaks scans it and Rustleaks skips it as binary. With `--pre-commit`,
  both follow `.gitattributes`. See [git](cli-reference.md#git).
- **Long entropy strings.** A rule `entropy` written as a TOML string with
  more than 800 significant digits is read as the correctly rounded
  number. Gitleaks can read another value, for example 0.01 for `1`
  followed by 801 zeros and `e-801`.
- **Unicode.** Rustleaks uses newer Unicode tables than the Go version that
  Gitleaks used (Unicode 15). For characters added to Unicode after version
  15, case folding and Unicode character classes in rules can give different
  results. ASCII text is not affected.
- **Archive limits.** Rustleaks limits the entries of one archive, the size
  of one member, the total decompressed bytes of one archive, and its
  temporary storage. Gitleaks has no such limits. When a limit is reached,
  Rustleaks prints a warning and skips the rest of the member or archive, so
  it can report fewer findings for a very large archive or a decompression
  bomb. A complete scan then fails with exit code 2. An archive file from Git
  history that is larger than its limit is skipped with a warning. See
  [Archives](resource-limits.md#archives).
- **Files with archive-like names.** With `--max-archive-depth 0`, the
  default, Rustleaks does not skip a file because of its name. Gitleaks
  skips, without reading it, any file whose name looks like an archive or
  compressed file by the name rules in [Archives](configuration.md#archives),
  such as `docker-compose.branch.yml` (`.br`), `app.browser.js` and
  `notes.zipper.txt`. Rustleaks reports the secrets in those files. With a
  higher `--max-archive-depth`, Rustleaks opens such a file as an archive,
  and scans it as a plain file when its content does not start like that
  format. Like Gitleaks, Rustleaks still skips files whose content starts
  like a binary format. See [Files that are
  skipped](cli-reference.md#files-that-are-skipped).
- **Parts of large files.** Both tools scan a file larger than 100,000
  bytes in parts. When Gitleaks finds no blank line near the end of a part,
  it cuts the file after a fixed number of bytes, also in the middle of a
  line, and misses a secret that lies across the cut. Rustleaks ends a part
  at a line break, so it reports such a secret. The parts of the two tools
  differ, so a secret that takes several lines can be found by one tool and
  missed by the other, and the columns of some findings in large files
  differ. In a file without a line break, Gitleaks also checks the start of
  each part for a binary format and skips the rest of the file on a match.
  Rustleaks checks only the start of the file. See [Parts of a
  file](resource-limits.md#parts-of-a-file).
- **Last line without a final newline.** When a
  [piece](reports.md#line-and-column-numbers) of input does not end with a
  newline, for example a file without a final newline, Gitleaks takes the
  line of a finding on its last line to start at the start of the piece. An allow
  comment on any earlier line then hides the finding, line allowlists
  (`regexTarget = "line"`) see the earlier lines, and the template `Line`
  field holds them. Rustleaks takes only the last line, so it reports these
  findings. `Line` then starts with the newline before the last line, as on
  other lines.
- **Redacted lines.** With `--redact` or `--redact=N`, Gitleaks masks only
  a finding's own secret in the template `Line` field, by its value, so a
  line with two secrets shows the other one. It replaces the whole `Line`
  of a finding in decoded text with its masked secret. Rustleaks
  masks every secret that the scan reports on the line where it is,
  including the secrets of required findings and the encoded text of
  secrets found in decoded text, which it replaces with `REDACTED` at any
  percent. Below 100 a mask keeps at most the start of its first secret, cut
  to a whole UTF-8 character. `Secret` and `Match` are redacted as in
  Gitleaks. See [Redaction](reports.md#redaction).
