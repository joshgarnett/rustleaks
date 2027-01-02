# Reports

This guide is for people who save Rustleaks findings to a file or send them to
another tool. It lists the report formats and the fields of a finding.

## Writing a report

Rustleaks writes a report only when you give `--report-path` (`-r`):

```sh
rustleaks git . --report-path findings.json
rustleaks git . --report-format csv --report-path findings.csv
rustleaks dir . --report-format sarif --report-path -
```

| Flag | Meaning |
| --- | --- |
| `--report-path PATH`, `-r PATH` | Where to write the report. `-` means standard output. The parent folder must exist. See [Report files](#report-files). |
| `--report-format NAME`, `-f NAME` | `json`, `csv`, `junit`, `sarif` or `template`. |
| `--report-template FILE` | The template file for `--report-format template`. |

Without `--report-format`, Rustleaks picks the format from the file extension:
`.json`, `.csv` or `.sarif`. For any other extension, and for `-`, you must
give `--report-format`. To use a template, give both
`--report-format template` and `--report-template FILE`.

The report is written at the end of the scan, even when there are no findings.
Log lines go to standard error. Leave `--verbose` off when piping a report
from `--report-path -` to another program: verbose findings also go to
standard output, before the report.

### Report files

A report without `--redact` holds secrets. Rustleaks writes the report file
with these rules:

- If nothing is at the path, Rustleaks creates a new file. On Unix, the new
  file has mode `0600`, so only its owner can read it.
- If a regular file is at the path, Rustleaks replaces its contents. The
  file keeps its owner and mode. To make an old report private, delete it
  or change its mode before the scan.
- If a symbolic link is at the path, the scan fails before it starts, with
  exit code 1. Rustleaks does not follow the link and does not change the
  file it points to. A link that is put at the path during the scan is also
  refused.
- If a folder is at the path, the scan fails before it starts, with exit
  code 1.
- If a device or a named pipe is at the path, such as `/dev/null`,
  Rustleaks writes to it.
- On Unix, `/dev/stdout`, `/dev/stderr` and `/dev/fd/N` (N is a number)
  are opened by name, and their links are followed. These names lead to
  streams that Rustleaks already has open, such as a pipe or a file that the
  shell redirects to. Only these exact names are treated this way. `-` is
  the portable way to write to standard output.
- On Windows, a DOS device name such as `NUL`, `CON`, `AUX`, `PRN`, `COM1`
  to `COM9` or `LPT1` to `LPT9`, in any letter case and with or without an
  extension, and a path that starts with `\\.\` are opened by name.
  `--report-path NUL` discards the report.

Rustleaks checks only the last part of the path. Symbolic links in the
folders above it are followed. For example, with `--report-path
out/report.json`, a link named `report.json` is refused, but if `out` is a
link to another folder, the report is written in that folder.

Mode `0600` also applies when Rustleaks runs as root in a container. A
report that root writes to a folder shared with the host can then be read
on the host only by root. Run the container as the host user, or change the
mode of the report after the scan.

On Windows, a new file gets the default permissions of its folder. A
symbolic link at the path is refused in the same way.

In a folder that other users can write to, such as `/tmp`, another user can
create a file at the report path before the scan. Rustleaks then writes the
report to that file, which keeps that user as its owner, unless the system
refuses to open it. Linux refuses this in a sticky folder such as `/tmp`
when `fs.protected_regular` is on. Write reports to a folder that only you
can write to.

## Redaction

`--redact` replaces each secret with `REDACTED` in reports and in `--verbose`
output. `--redact=N` hides N percent of each secret and keeps the start. See
[`--redact`](cli-reference.md#reports-and-output) for how to write the value.

Redaction replaces the `Secret` field. In `Match` it masks every secret
that the scan reports inside the match, where it is, and every copy of
the finding's own secret. The template `Line` field of each finding masks
every secret that the scan reports on that line where it is, including the
secrets of required findings, so a line with two secrets shows neither in
the `Line` of either finding. Secrets that overlap or touch are masked as
one. With `--redact=N` below 100, a mask keeps at most the start of its
first secret, never a part of a later one, and never part of a UTF-8
character. The encoded text of a secret found in decoded text is replaced
with `REDACTED` at any percent. The SARIF snippet holds the secret, so it is
redacted too. `Match` can hold more of a credential than its secret. Use
`--redact` (100) whenever a report leaves the machine that ran the scan, for
example when you upload SARIF to GitHub.

## Finding fields

JSON reports and templates use these field names. Other formats use the same
values under the names shown in their sections below.

| Field | Meaning |
| --- | --- |
| `RuleID` | The ID of the rule that matched. |
| `Description` | The rule description. |
| `StartLine`, `EndLine` | The first and last line of the match. Lines start at 1. A finding of a rule that has only a `path` pattern has line 0. See [Line and column numbers](#line-and-column-numbers). |
| `StartColumn`, `EndColumn` | The byte columns of the first and last byte of the match. See [Line and column numbers](#line-and-column-numbers). |
| `Match` | The text that the rule matched. |
| `Secret` | The part of the match that is the secret. |
| `File` | The file path, as Rustleaks reports it. Empty for `stdin`. A file inside an archive has `!` between the archive path and the inner path, for example `bundle.zip!config/app.env`. |
| `SymlinkFile` | For a file reached through a symbolic link, the link path. Otherwise empty. |
| `Commit` | The commit ID for findings in Git history. Otherwise empty. |
| `Link` | A web link to the line. Only present when Rustleaks can build one. See [Using Rustleaks in CI](ci.md#links-to-findings). |
| `Entropy` | The Shannon entropy of the secret. |
| `Author`, `Email`, `Date`, `Message` | Commit metadata for findings in Git history. Otherwise empty. |
| `Tags` | Tags from the rule. Findings in decoded text also have a `decoded:NAME` tag for each decoding step (`base64`, `hex`, `percent` or `unicode`) and a `decode-depth:N` tag. |
| `Fingerprint` | The ID used by ignore files. `file:rule-id:line`, with `commit:` in front for findings in Git history. |

Paths use `/` as the separator, even on Windows.

## Line and column numbers

`StartLine` and `EndLine` count lines from 1. `StartColumn` and `EndColumn`
count bytes from 1. A character that takes more than one byte in UTF-8 takes
more than one column. `EndColumn` is the column of the last byte of the match.
For a finding in decoded text (tag `decoded:...`), the columns cover the
encoded text in the input.

A finding from a rule that has only a `path` pattern, such as the built-in
`pkcs12-file` rule, has line and column 0. Its fingerprint ends in `:0`.
SARIF counts lines and columns from 1, so in a SARIF report such a finding
has line and column 1. See [SARIF](#sarif).

Rustleaks scans its input in pieces. A piece is the added lines of one Git
diff hunk, or one part of a file or of standard input. Rustleaks reads Git
history with `git log -p -U0`, so a hunk is one block of changed lines. Files
and standard input are read in parts of about 100,000 bytes (see
[Resource limits](resource-limits.md)), so a smaller input is one piece.
Most parts start at the start of a line, and each part after the first
repeats the last lines of the part before it. A part starts inside a line in
two cases. One is after the cut of a line that is longer than 125,000 bytes.
The other is after spaces, tabs or carriage returns that follow a blank line
at the end of the part before it, when the part repeats nothing. Columns on
that line then count from the start of the part. See [Parts of a
file](resource-limits.md#parts-of-a-file).
The `rustleaks-core` library
scans each `Fragment` as one piece, and the Go, Python and Node.js packages
scan the input of each scan call as one piece.

On the first line of a piece, the column is the position of the byte in its
line, counting from 1. On every later line, the column is the position plus
1. `EndColumn` follows the same rule.

For example, take a configuration with one rule that matches `TOKEN`, and a
file with these three lines:

```text
TOKEN
TOKEN
  TOKEN
```

| Line | Position of the first `T` | `StartColumn` | `EndColumn` |
| ---: | ---: | ---: | ---: |
| 1 | 1 | 1 | 5 |
| 2 | 1 | 2 | 6 |
| 3 | 3 | 4 | 8 |

Line 1 is the first line of the file, so its columns are the positions. Lines
2 and 3 are later lines, so their columns are 1 higher. To get the position on
a later line, subtract 1 from the column.

A match that starts before the last line break of its piece and ends after
it is an exception, for example one that includes that line break or runs to
the end of a file without one. `EndLine` is then the same as `StartLine`, and
`EndColumn` is 0. SARIF reports give the real end of such a match; see
[SARIF](#sarif).

The lines and columns always describe the whole match, also when the secret is
only part of it. For a rule whose match starts before the secret, `StartLine`
can be an earlier line than the line of the secret.

Rustleaks keeps this rule for these reasons:

- A baseline entry matches a finding only when `StartColumn` and `EndColumn`
  are equal. With other columns, findings in existing baselines would come
  back as new findings. See [Baselines](configuration.md#baselines).
- SARIF `startColumn` and `endColumn` use the same values, except for the
  exception above.

Ignore files do not use columns. A fingerprint holds only the file, rule ID,
start line and, for Git history, the commit.

The library and the packages also give the exact byte range of each match
and secret in the input, except for findings in decoded text and findings of
`path`-only rules. Use the ranges, not lines and columns, to find or change
the bytes. See [Reading findings](library.md#reading-findings) for Rust.

## JSON

`--report-format json` writes an array with one object for each finding,
using the fields above. A scan with no findings writes `[]`.

## CSV

`--report-format csv` writes a header row and one row for each finding. The
columns are `RuleID`, `Commit`, `File`, `SymlinkFile`, `Secret`, `Match`,
`StartLine`, `EndLine`, `StartColumn`, `EndColumn`, `Author`, `Message`,
`Date`, `Email`, `Fingerprint` and `Tags`, with `Link` added when the first
finding has a link. Tags are separated by spaces. CSV has no `Description` or
`Entropy` column. A scan with no findings writes an empty file.

## JUnit

`--report-format junit` writes JUnit XML with one test suite named
`rustleaks`. Each finding is one failed test case. The failure text holds the
finding as JSON.

## SARIF

`--report-format sarif` writes SARIF 2.1.0. Each finding is one result:

| SARIF field | Value |
| --- | --- |
| `ruleId` | `RuleID` |
| `message.text` | The rule ID, file and commit in a sentence |
| `locations[0].physicalLocation.artifactLocation.uri` | `SymlinkFile` if set, otherwise `File` |
| `locations[0].physicalLocation.region` | `StartLine`, `StartColumn`, `EndLine`, `EndColumn` and a `snippet` that holds the secret |
| `partialFingerprints` | `commitSha`, `email`, `author`, `date` and `commitMessage` |
| `properties.tags` | `Tags` |

A finding with line 0, from a rule that has only a `path` pattern, has
`startLine`, `startColumn`, `endLine` and `endColumn` set to 1, because SARIF
counts from 1 and GitHub code scanning needs all four fields.

For a match that ends after the last line break of its piece, where
`EndColumn` is 0, `endLine` and `endColumn` give the line and column where
the match ends, counted as the other columns are. A match that ends right
after a line break ends at column 1 of the next line, as in SARIF 2.1.0.

The `tool.driver.rules` list holds every rule in the configuration, with its
ID and description.

The tool is named `rustleaks`, with `semanticVersion` set to the Rustleaks
version and `informationUri` set to the Rustleaks repository. If you move
from Gitleaks, see [SARIF and JUnit
reports](moving-from-gitleaks.md#sarif-and-junit-reports).

## Templates

`--report-format template --report-template FILE` renders your own text
format. Templates use the small part of the Go `text/template` language
listed below, with limits on size and work. The data is the list of
findings.

```text
{{range .}}{{.RuleID}} {{.File}}:{{.StartLine}}
{{end}}
```

Inside `range`, these fields are available: `RuleID`, `Description`,
`StartLine`, `EndLine`, `StartColumn`, `EndColumn`, `Line`, `Match`, `Secret`,
`File`, `SymlinkFile`, `Commit`, `Link`, `Entropy`, `Author`, `Email`, `Date`,
`Message`, `Tags` and `Fingerprint`. `Line` is the source line that holds the
match. Except on the first line of a file, a Git diff hunk or standard input,
`Line` starts with the newline character before the line. `Tags` is a list,
so use it with `range` or `len`.

The template language supports:

- the actions `range`, `if`, `with` and `end`;
- variables, such as `{{range $i, $f := .}}` and `{{$x := .RuleID}}`. A
  field name cannot follow a variable, so write `{{with $f}}{{.RuleID}}{{end}}`
  instead of `{{$f.RuleID}}`;
- pipelines, such as `{{.RuleID | quote}}`;
- `{{-` and `-}}` to remove spaces around an action; and
- the functions `len`, `eq`, `ne`, `quote` and `sub`.

It does not support `else`, `define`, `template`, `block`, comments, or any
other function, such as `printf`, `now` or `date`. A template that uses one
fails with an error.

This example prints one line for each finding, with its index and the quoted
rule ID, and then the number of findings:

```text
{{range $i, $f := .}}{{$i}} {{.RuleID | quote}} {{.File}}:{{.StartLine}}
{{end}}total: {{len .}}
```

The template size, the number of actions and the nesting depth are limited.
See [Limits on input you give
Rustleaks](resource-limits.md#limits-on-input-you-give-rustleaks) for the
numbers. An action is one `{{ }}` block that Rustleaks evaluates, or one pass
through a `range`. The action limit grows with the number of findings, and
the example above uses 5 actions for each finding, so normal templates stay
far below it. A template whose work grows faster than the number of
findings, such as a `range` over all findings inside another, still stops
with an error.

## Field order

The order of keys in JSON objects and of columns in CSV files can change in a
later Rustleaks version. Read fields by name, not by position. Field names,
types and meanings do not change.
