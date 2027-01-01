# Configuration

This guide is for people who run the `rustleaks` command and want to change
which secrets it reports. It covers the configuration file, how Rustleaks
finds it, and the ways to hide findings you have already reviewed.

## The configuration file

Rustleaks uses the Gitleaks TOML configuration format. Most Gitleaks
configuration files work without changes. A file that has one of the
[values that fail to load](#values-that-fail-to-load), such as an unknown
field or two rules with the same ID, needs a fix first. Without a
configuration, Rustleaks scans with all of its [built-in
rules](built-in-rules.md).

A configuration file replaces the built-in rules unless it sets
`useDefault = true` in `[extend]`. A file with no rules of its own, such as
one with only an allowlist, then finds nothing, and the CLI logs a warning
about it.

A small configuration that adds one rule to the built-in rules looks like
this:

```toml
title = "Example config"

[extend]
useDefault = true
disabledRules = ["generic-api-key"]

[[rules]]
id = "example-internal-token"
description = "Internal service token"
regex = '''internal_token\s*=\s*"(it_[a-z0-9]{32})"'''
secretGroup = 1
entropy = 3.0
keywords = ["internal_token"]
tags = ["internal"]

[[rules.allowlists]]
description = "Ignore test fixtures"
paths = ['''(^|/)testdata/''']

[[allowlists]]
description = "Ignore known placeholder values"
stopwords = ["placeholder"]
```

### Top-level fields

| Field | Meaning |
| --- | --- |
| `title` | A name for the configuration. |
| `description` | Free text. |
| `minVersion` | The Gitleaks version that the configuration was written for. See [minVersion](#minversion). |
| `[extend]` | Builds this configuration on top of another one. See [Extending a configuration](#extending-a-configuration). |
| `[[rules]]` | One table for each rule. |
| `[[allowlists]]` | Global allowlists. They apply to every rule, or to the rules listed in `targetRules`. The older single `[allowlist]` table is also accepted. It cannot be used in the same file as `[[allowlists]]`. |
| `$schema` | A JSON Schema address for editors. Rustleaks ignores it. |

### Rule fields

| Field | Meaning |
| --- | --- |
| `id` | The rule ID. It appears in findings and fingerprints. |
| `description` | Text that appears in reports. |
| `regex` | The pattern to find. It uses Go regular expression syntax. |
| `secretGroup` | The capture group in `regex` that holds the secret. |
| `entropy` | The secret must have a Shannon entropy above this value. A secret at or below it is dropped. `0`, the default, or a negative value turns the check off. A value that is not a finite number, such as `inf`, `nan` or `"NaN"`, fails to load. |
| `keywords` | The rule runs only when one of these words appears in the input. Case does not matter. |
| `path` | A Go regular expression for the file path. With `regex`, both must match. Without `regex`, the rule reports the file itself. |
| `tags` | Labels copied into each finding. |
| `[[rules.allowlists]]` | Allowlists that apply to this rule only. The older single `[rules.allowlist]` table is also accepted. It cannot be used in the same rule as `[[rules.allowlists]]`. |
| `[[rules.required]]` | Other rules that must also match nearby. Each entry has an `id` and optional `withinLines` and `withinColumns`. A rule with the ID of a base rule keeps the list of the base rule; see [Extending a configuration](#extending-a-configuration). |
| `skipReport` | When `true`, the rule is used only as a required rule and its own findings are not reported. A rule with the ID of a base rule keeps the value of the base rule; see [Extending a configuration](#extending-a-configuration). |

Field names are not case sensitive, so `secretGroup` and `secretgroup` mean
the same thing. A field that this page does not list fails to load; see
[Unknown fields](#unknown-fields).

### Allowlist fields

An allowlist hides a finding when its conditions match.

| Field | Meaning |
| --- | --- |
| `description` | Free text. |
| `regexes` | Go regular expressions tested against the part of the finding chosen by `regexTarget`. |
| `regexTarget` | `secret` (the default), `match` or `line`. |
| `paths` | Go regular expressions tested against the file path. |
| `commits` | Commit IDs. Case does not matter. |
| `stopwords` | Words that hide the finding when the secret contains them. Case does not matter. |
| `condition` | `OR` (the default) hides the finding when any field matches. `AND` needs every field that is set to match. |
| `targetRules` | Global allowlists only. The rule IDs that the allowlist applies to. Empty means all rules. |

A directory scan, and a scan of the first level of an archive, skip a file
without reading it when the path alone hides every finding in it. That is
so when its path matches a `paths` pattern of a global allowlist without
`targetRules`, under `OR`, or under `AND` when `paths` is the only field of
that allowlist. Under `AND` beside `regexes`, `stopwords` or `commits`, the
file is read, and the allowlist hides only the findings that match every
field.

### Extending a configuration

The `[extend]` table builds your configuration on top of a base:

| Field | Meaning |
| --- | --- |
| `useDefault` | When `true`, the base is every built-in rule. |
| `path` | The path to a base configuration file. |
| `disabledRules` | Rule IDs from the base to leave out. A rule that another rule needs through `[[rules.required]]` stays, but reports no findings of its own. An ID that names no rule of the base turns nothing off. |
| `url` | Accepted for Gitleaks configurations and ignored. Rustleaks does not load a base from a URL. |

You cannot set both `useDefault` and `path`.

A rule in your file can have the same ID as a base rule. Then the values you
set for `description`, `regex`, `path`, `entropy` and `secretGroup` replace
the base values. Your `keywords`, `tags` and allowlists are added to the base
values. The rule keeps the `skipReport` and `[[rules.required]]` of the base
rule, and its own are ignored. To change them, list the rule in
`disabledRules` and define it again in full.

Global allowlists from both files apply. A global allowlist with
`targetRules` in a base applies to the base rules that it names and that
remain, as when you use the base on its own, also when your file has a rule
with the same ID. It does not apply to a rule that only your file has. A
`targetRules` ID that names a rule that your file, or a file between yours
and the base, turns off with `disabledRules` is skipped. That is so also
when the rule stays because another rule needs it, and when your file
defines the rule again. An ID that names no rule of the base is skipped
too, although it fails to load when you use the base on its own.

The CLI logs a warning for each setting that the merge ignores:

- a `disabledRules` ID that names no rule of the base, or any
  `disabledRules` ID in a file that sets neither `useDefault` nor `path`;
- `skipReport = true`, or a `[[rules.required]]` list that differs from the
  list of the base rule, on a rule with the ID of a base rule;
- a `targetRules` ID of a base that is skipped.

The warning names the rule ID, the setting and the configuration file. Each
level of `extend` is checked against its own base. The CLI logs at most 100
such warnings, the ones of your file first, and then one line with the
number of the others. A warning does not change the scan or its exit code.
The Go, Python and Node.js packages load such a configuration without a
warning.

The CLI reads a relative `path` from the current working folder, not from the
folder of the configuration file.

Rustleaks follows at most two levels of `extend`: your file, its base, and the
base of that base. An `[extend]` table in the third file is ignored, and
Rustleaks does not warn about it.

### minVersion

`minVersion` names the Gitleaks version that the configuration was written
for. Rustleaks supports the configuration settings of Gitleaks 8.30.0. When
`minVersion` is newer, Rustleaks prints a warning, because the configuration
may use settings that it does not support, and still runs the scan. A field
that Rustleaks does not know still fails to load, as an [unknown
field](#unknown-fields). A `minVersion` that is not a valid version, such as
`minVersion = "latest"`, is an error. The built-in rules ask for `v8.25.0`,
so they do not cause a warning.

### Values that fail to load

Some values load in Gitleaks but turn detection off without a sign.
Rustleaks stops with an error when a configuration, or a configuration that
it extends, has one of them. The error names the rule or allowlist and the
value, and says how to get the effect you want. To turn off a rule, list
its ID in `[extend] disabledRules`, or delete it from your own file. To
change a rule of a base configuration, add a rule with the same ID, as
[Extending a configuration](#extending-a-configuration) describes.

Unknown fields and duplicate rule IDs fail in the file that has them. The
other values are checked after Rustleaks applies `[extend]`: a value of a
base configuration fails only when it is still in effect, not when your
file turns its rule off with `disabledRules` or replaces the value. An
error for a value of a base configuration starts with `failed to load
extended config`. A non-finite `entropy`, such as `inf`, fails in its own
file, even when your file turns its rule off.

For a base configuration, the CLI prints `extended config error:` and the
table or rule, but not the key, pattern or value from that file, because a
configuration in a scanned folder can extend any file that you can read.
To see the whole message, run the scan with `--config` and the base file.

#### Unknown fields

A field that this page does not list is an error, at any level. A typo such
as `[[rule]]` for `[[rules]]` or `secret_group` for `secretGroup` would
otherwise be ignored, and `[[rule]]` would leave a configuration with no
rules. The error suggests a listed field with a similar name, for example
`config has unknown key 'rule' (did you mean 'rules'?)`. It also names the
field to use for some fields from other tools or in the wrong table. A
top-level `disabledRules` belongs in `[extend]`, and `stopwords` under a rule
belongs in `[[rules.allowlists]]`. Use `allowlist` for `whitelist`,
`condition` for `matchCondition`, `paths` for `files`, and `targetRules` for
an allowlist's `rules` or `targets`. A rule has no `enabled` or `disabled`
field: remove the rule or list its ID in `[extend] disabledRules`. Case does
not matter. A field written with the Kelvin sign (U+212A) for `k`, the long s
(U+017F) for `s` or the capital I with a dot (U+0130) for `i`, which
Gitleaks reads as that letter, loads and is ignored.

#### Duplicate rule IDs

When two or more `[[rules]]` entries in one file have the same ID, only the
last would take effect, and the others would be dropped without a sign.
Give each rule its own ID, or remove the entries you do not want. To change
a rule of a base configuration, define it once in the file that extends the
base, as [Extending a configuration](#extending-a-configuration) describes.
To turn a rule off, list its ID in `[extend] disabledRules`.

#### Empty keywords

An empty keyword never matches, so a rule whose keywords are all empty, as
in `keywords = [""]`, never runs. To run a rule on all input, leave out
`keywords`. An empty keyword beside one that is not empty, as in
`keywords = ["token", ""]` or the string `keywords = "token,"`, which is
split at commas, loads.

#### Entropy of 7.5 or more

The scan drops a finding whose secret has a Shannon entropy at or below the
rule's `entropy`. An ASCII secret reaches at most 7, and no secret goes
above about 7.41, so a rule with `entropy` of 7.5 or more never reports.
Use a value below 7, typically from 2 to 5, or `0` for no check. Values
below 7.5, and negative values, load. A rule without a `regex` reports the
file and has no entropy check, so its `entropy` is not checked.

#### Allowlist patterns that match everything

A `regexes` or `paths` pattern can match every value. Examples are an empty
pattern, `a*`, `(test|example|)` with its empty last choice, and `^` or `$`
alone. Rustleaks treats a pattern as matching everything when it can match
an empty string with no anchor, or with only start anchors or only end
anchors. A pattern that can still fail to match, such as `^$` or
`\btest\b`, is not.

Such a pattern makes the allowlist hide every finding that it is checked
against: under the default `OR` condition, or under `AND` when each of its
criteria has such a pattern and it has no `commits` or `stopwords`. Under
`AND` beside a criterion that can fail, such as `regexes = [".*"]` with
`paths = ["vendor/"]`, the allowlist loads. Empty `commits` and
`stopwords` entries load, because they never match.

Rustleaks rejects the allowlist when it hides every finding of a rule in
this way. An allowlist of a rule is checked for that rule. A global
allowlist is checked for each rule in its `targetRules`, or for every rule
when it has none, and fails when it hides every finding of one of them. A
finding of a rule without a `regex` is checked only against `commits` and
`paths`, so a `regexes` pattern does not count for such a rule. A global
allowlist with `regexes = [".*"]` loads when no rule has a `regex`, and
fails when one has. A path pattern does not hide a finding that has no
path, such as one from `stdin`.

A rule in your file with the ID of a base rule keeps the allowlists of the
base rule, and the global allowlists of the base whose `targetRules` name
it. So such an allowlist that hides every finding still fails. To leave it
out, list the rule in `disabledRules` and define the rule again in your
file.

#### Negative withinLines or withinColumns

No finding is a negative number of lines or columns away, so a
`[[rules.required]]` entry with a negative `withinLines` or `withinColumns`
keeps its rule from ever reporting. Use `0` for the same line or column, or
leave the field out to allow any distance. A rule without a `regex` reports
the file and does not use `[[rules.required]]`, so its distances are not
checked.

#### skipReport rules that no rule requires

A rule with `skipReport = true` reports nothing of its own. It is useful
only when another rule lists it in `[[rules.required]]`. Rustleaks checks
this after it applies `[extend]`, so a base configuration can define a
helper that a rule of your file requires. Your file must then also have a
`[[rules]]` entry with the helper's ID, because `[[rules.required]]` names
only rules of its own file. Rustleaks does not check the built-in rules, or
a helper of a rule that `disabledRules` turns off. `[[rules.required]]` on
a rule that changes a rule of a base configuration is ignored, as
[Extending a configuration](#extending-a-configuration) says. When that
leaves a helper with no rule that requires it, the error says so.
Otherwise the CLI logs a warning.

## Where Rustleaks finds the configuration

Rustleaks uses the first source in this list that is set:

1. `--config PATH` or `-c PATH`.
2. The `RUSTLEAKS_CONFIG` environment variable, a path to a file.
3. The `RUSTLEAKS_CONFIG_TOML` environment variable, which holds the TOML
   text itself.
4. The `GITLEAKS_CONFIG` environment variable, the legacy name for
   `RUSTLEAKS_CONFIG`.
5. The `GITLEAKS_CONFIG_TOML` environment variable, the legacy name for
   `RUSTLEAKS_CONFIG_TOML`.
6. A `.rustleaks.toml` file in the folder you scan.
7. A `.gitleaks.toml` file in the folder you scan, the legacy name for
   `.rustleaks.toml`.
8. All built-in rules, when none of the above is set.

Empty values are skipped. Steps 6 and 7 apply when the scan target is a
folder: the folder for `dir`, the repository for `git`, and the current folder
for `stdin`. When `dir` scans a single file, Rustleaks does not look for these
files.

A scan skips some configuration files and the baseline file, so their
contents are not reported as findings:

- With `--config`, the scan skips that file.
- Without `--config`, the scan skips both `.rustleaks.toml` and
  `.gitleaks.toml` in the folder you scan, even when it used another
  configuration. A file named by `RUSTLEAKS_CONFIG` or `GITLEAKS_CONFIG` is
  scanned.
- With `--baseline-path`, the scan skips the baseline file.

Rustleaks compares the path as you wrote it with the path it reports. For
example, `rustleaks dir . -c my.toml` skips `my.toml`, but
`rustleaks dir . -c ./my.toml` scans it, because the report path is
`my.toml`. A `git` scan reports paths relative to the repository, so it skips
`.rustleaks.toml` and `.gitleaks.toml` only when you scan the current folder,
as in `rustleaks git .`. `rustleaks git repo` scans them.

To see which configuration a scan used, run it with `--log-level debug`.
Rustleaks then logs a line such as `using config <embedded-default>`.

## Choosing rules with --enable-rule

`--enable-rule ID` limits the scan to the named rules. Repeat the flag or
separate IDs with commas:

```sh
rustleaks dir . --enable-rule aws-access-token,github-pat
```

An unknown rule ID stops the scan with an error. If a selected rule has
`[[rules.required]]` entries, the required rules stay in the scan even when
you do not select them, but they report no findings of their own.

## Leaving out rules with --disable-rule

`--disable-rule ID` removes the named rules from the configuration that the
scan uses, whatever its source, for this scan only. It takes IDs as
`--enable-rule` does:

```sh
rustleaks dir . --disable-rule generic-api-key
```

With `--enable-rule`, the scan uses the selected rules without the removed
ones. An ID that is not in the configuration stops the scan with an error,
and so does removing every rule. A removed rule that a remaining rule needs
through `[[rules.required]]` stays in the scan and reports no findings of
its own. To leave a rule out of every scan, use `disabledRules` under
`[extend]` in a configuration file.

## Ignore files

An ignore file lists findings that Rustleaks should not report. Rustleaks
reads `.rustleaksignore` files and files with the legacy name
`.gitleaksignore`. Both use the same format, and Rustleaks uses all of
them together.

Rustleaks looks in these places:

- the path given with `--rustleaks-ignore-path` (`-i`), which can be an ignore
  file or a folder that holds one. The default is the current folder.
  `--gitleaks-ignore-path` is the legacy name of this flag;
- the folder you scan. For `stdin`, this is the current folder.

Each line holds the fingerprint of one finding. Copy fingerprints from the
`Fingerprint` field of a report or of `--verbose` output.

```text
# A finding in the working tree or in any commit
src/config.py:generic-api-key:12

# A finding in one commit only
4b825dc642cb6eb9a060e54bf8d69288fbee4904:src/config.py:generic-api-key:12
```

A fingerprint is `file:rule-id:line`, or `commit:file:rule-id:line` for a
finding in Git history. The first form also hides the same finding in every
commit. For `stdin`, the file part is empty, so a fingerprint looks like
`:aws-access-token:1`. Blank lines and lines that start with `#` are skipped.
Backslashes in the file part are read as `/`. Rustleaks warns about lines with
a different number of fields.

The file part is the path as Rustleaks reports it, which depends on the path
you give on the command line. `rustleaks dir .` reports `src/config.py`, while
`rustleaks dir project` reports `project/src/config.py`. Scan with the same
path each time, or your fingerprints will not match.

## Baselines

A baseline is a JSON report from an earlier scan. With
`--baseline-path FILE` (`-b FILE`), Rustleaks reports only findings that are
not in the baseline.

```sh
rustleaks git . --report-format json --report-path baseline.json
rustleaks git . --baseline-path baseline.json
```

A finding matches a baseline entry when these fields are equal: rule ID,
description, start and end line, start and end column, file, commit, author,
email, date, commit message and entropy. The match and secret must also be
equal, unless the scan uses `--redact`. Because columns are compared exactly,
make baselines with Rustleaks. A baseline from Gitleaks 8.30.0 also matches,
but it does not cover findings from rules that Gitleaks does not have. See
[Moving from Gitleaks](moving-from-gitleaks.md#what-keeps-working). See
[Line and column numbers](reports.md#line-and-column-numbers) for how
columns are counted.

If Rustleaks cannot read or parse the baseline file, or the file is larger
than 256 MiB, it logs an error and scans without a baseline. Every earlier
finding is then reported again. The
exit code does not show this, so check the log.

## Allow comments

Add `rustleaks:allow` to a line to hide findings on that line. The legacy
`gitleaks:allow` comment also works.

```python
api_key = "example-not-a-secret"  # rustleaks:allow
```

The marker is case sensitive and can appear anywhere on the line. To report
these findings anyway, use `--ignore-rustleaks-allow`.
`--ignore-gitleaks-allow` is the legacy name of the same flag.

## Decoding

By default Rustleaks decodes Base64, hex, percent-encoded and Unicode-escaped
text up to 5 levels deep, and scans the decoded bytes too. Change the depth
with `--max-decode-depth N`. Use `0` to turn decoding off. Findings in decoded
text have tags such as `decoded:base64` and `decode-depth:1`.

`--base64-mode` selects how Base64 is decoded:

- `compatible`, the default, decodes padded standard Base64 and unpadded
  URL-safe Base64. It keeps the result only when every decoded byte is in
  the range 0x09 to 0x7E.
- `extended` also decodes padded URL-safe and unpadded standard Base64, and
  keeps decoded bytes outside that range. It can find secrets that
  `compatible` mode misses.

Limits of the Base64 modes:

- `extended` rejects Base64 whose unused trailing bits are not zero.
- Both modes find candidates the same way. A candidate needs at least 16
  Base64 characters and must contain a digit or a symbol. It can be part of
  a longer run of text.
- Neither mode finds every Base64 value. Neither mode checks that a whole
  carrier, such as a long malformed string, is valid Base64.
- The decode depth and scan budgets still apply.

## Archives

By default Rustleaks does not open archives. `--max-archive-depth` is 0.
Files whose content starts like a known archive format, such as ZIP, gzip or
TAR, are skipped as binary, without a warning. Other files are read as plain
text, whatever their name. See [Files that are skipped](cli-reference.md#files-that-are-skipped).

With `--max-archive-depth N` above 0, Rustleaks opens archives and scans the
files inside them, up to N levels of archives inside archives.

Rustleaks picks the format of a file from its name. A name that contains
`.tar`, `.zip`, `.7z` or `.rar`, or that ends in `.tgz`, is an archive. A
name that contains `.gz`, `.xz`, `.zst`, `.zz`, `.br`, `.bz2`, `.lz4`, `.sz`
or `.s2`, or that ends in `.lz` or `.mz`, is a compressed file. For example,
`data.tar.gz` is a compressed TAR archive, and `backup.zip.old` is also read
as a ZIP archive. Inside an archive, the name is the whole path of the
member, so a folder name counts too.

Rustleaks opens such a file only when its first 512 bytes start like that
format, for example with the gzip or 7z signature or a valid TAR header.
Otherwise it scans the file as a plain file, at every archive depth. So a
text file such as `deploy.target.yml` (`.tar`) or `app.browser.js` (`.br`)
is scanned for secrets. Binary content is still skipped, as at depth 0.

- Brotli has no signature. A `.br` file is read as Brotli unless decoding
  its first 512 bytes fails, or a Brotli stream ends in them and other
  bytes follow it. Some single bytes, such as `;`, are a whole Brotli
  stream, so a text file that starts with one is still scanned as text.
  Other bytes after a longer Brotli stream give a decode warning.
- Other bytes after the end of a zlib stream, such as in a `.zz` file, give
  a decode warning and are not scanned. For zlib and Brotli, the decoded
  bytes are scanned and reported before the warning, also in a complete
  scan, which the warning makes incomplete.
- A ZIP or RAR file whose signature comes after other data, such as a
  self-extracting program, is opened too. Below the depth limit, the
  whole file is scanned as a plain file only when it cannot be opened. The
  data before the archive is also scanned as plain content. For RAR, these
  are the bytes before the signature. For ZIP, they are the bytes before
  the first member header, when Rustleaks can find where the first member
  starts within the [archive entry limit](resource-limits.md#archives). This prefix keeps the
  archive's path, such as `bundle.zip` or `outer.tar!bundle.zip`, and starts
  at byte 0 and line 1 of that input. Ordinary file limits and the binary
  check apply.
- When a ZIP or RAR is opened, the data after the end of the archive, such
  as appended text, is scanned the same way under the archive's own path,
  after the members. For ZIP this includes the archive comment. Its line
  numbers count from the start of the input. Columns on its first line
  count from the end of the archive, not from the start of that line. At the depth limit, a file that opens is scanned whole as a plain
  file under its own path, as with `--max-archive-depth 0`, and then gives
  the warning that skips its members. So a secret in the program, or in a
  member stored without compression, is still found. In a complete scan, a
  file larger than `target_bytes` is not scanned at the depth limit and
  only gives the warning. A damaged self-extracting ZIP, a program with no
  ZIP end record after it, is a plain file, and the binary check skips a
  Windows program (`MZ`) without a warning.
- A compressed TAR name, such as `x.tar.gz`, whose decompressed content does
  not start like a TAR is scanned as one decompressed file, as `x.gz` is.
- A file that starts like its format and is damaged later, or that ends
  inside the signature, gives a corrupt archive or decode warning.
- An empty file gives no warning.

In a Git scan, Git shows no text for a blob that it takes as binary, such as
a file with a NUL byte near its start. With `--max-archive-depth` above 0, a
binary blob whose path contains an archive name, in the file name or in a
folder name such as `site.zip/config.dat`, goes to the archive reader, which
picks the format from the file name alone. A blob whose file name is an
archive name and whose content starts like that format is opened. Every
other blob that the reader gets is scanned as a plain file, with the same
binary check as other files. All other binary blobs are skipped.

A file inside an archive is reported with `!` between the archive path and the
path inside it, for example `bundle.zip!config/app.env`. For a TAR member,
Rustleaks takes the path from the PAX `path` record, then from the GNU long
name, and otherwise from the TAR header, so long and non-ASCII paths are
reported in full. A PAX `size` record sets the size of the member. Rustleaks
also reads the size in the GNU base-256 form, which GNU tar writes for a
member of 8 GiB or more.

Rustleaks reads most archives as streams. Some formats keep parts in memory.
Archive size, entry and temporary storage limits apply. See
[Archives](resource-limits.md#archives).

## Other scan options

See the [command reference](cli-reference.md) for every other flag, such as
`--max-target-megabytes`, `--follow-symlinks` and `--timeout`.
