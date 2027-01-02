# Rule authoring

This page is for contributors who add or change built-in rules: the
Gitleaks-based rules in `gitleaks.toml` and the Rustleaks rule files. Every
scan without a configuration, and every configuration with
`[extend] useDefault = true`, uses all of them. The page covers the rule
files, the checks of the rule file loader, the fields that only rule files
can use, and the steps for a change. For what users see, see
[Built-in rules](../user/built-in-rules.md).

## Rule files

The Rustleaks rule files live in `crates/rustleaks-core/default/` and are built into
`rustleaks-core` as the constants `config::EXTRA_RULES_V1`,
`config::PROVIDER_RULES_V1` and `config::CONNECTION_RULES_V1`. They are
hidden from the documented API and are there for the tests and the
evaluation tools. The loader for them is in `src/native.rs`.

| Rule file | Rules | Files |
| --- | ---: | --- |
| `rustleaks-extra-v1` | 11 | `.toml`, `.md` |
| `rustleaks-providers-v1` | 315 | `.toml`, `.md`, `.provenance.json` |
| `rustleaks-connections-v1` | 27 | `.toml`, `.md`, `.provenance.json` |

- `<id>.toml` holds the rules.
- `<id>.md` is the reference for maintainers: loading, rules, shared
  boundaries, provenance and license. It ships in the crate package, so a
  link that leaves the crate uses an absolute
  `https://github.com/joshgarnett/rustleaks/blob/main/...` URL. Maintenance
  notes for each rule file are in
  [Notes for each rule file](#notes-for-each-rule-file).
- `<id>.provenance.json` records, for each imported rule, the source,
  revision, file hash, original pattern and the changes made.
- `LICENSE.betterleaks`, `LICENSE.kingfisher`, `LICENSE.veles` and `NOTICE`
  keep the license and attribution of imported rules.

Rule counts include hidden helper rules that other rules depend on.

`ConfigLoader` adds every Rustleaks rule file to the Gitleaks-based rules in
`gitleaks.toml`. The Rustleaks rule files do not change that file.

## What the rule file loader enforces

`ConfigLoader` compiles the Gitleaks-based rules and then each Rustleaks
rule file, in the order of the table above, with the rule file loader. It
adds these checks before the normal configuration loader runs:

- Every rule ID starts with `rustleaks.` and uses a bounded ASCII grammar.
- Unknown TOML fields are rejected at every table level. Two spellings of one
  field that differ only in case are rejected. Known case-insensitive aliases
  and named-table shorthand still work. Positional table sequences are
  rejected. Error messages do not repeat unknown field names or values.
- A rule ID collision fails. There is no override: a rule file cannot
  replace or turn off an existing rule.
  A reviewed overlap (see [Same secret from two rules](#same-secret-from-two-rules))
  drops one finding only where another rule reports the same secret.
- `extend`, global allowlists and `minVersion` are rejected inside a rule file.
  Rule allowlists and required rules use the normal loader rules.

The built-in rule files must compile, so the tests fail when an edit breaks
one of these checks. The tests in `tests/rule_files/` compile changed rule
file text with `native::compile_rule_files`, which only the crate's own
tests can call.

The normal loader (a configuration given to `ConfigLoader`, `--config`,
configuration variables and `extend`) rejects the rule file tables
described below. It also rejects top-level `overlaps` and `joins` keys, as
it rejects any unknown key (`ConfigError::UnknownKey`), so a configuration
file cannot declare overlaps or joins.

## Rule file features

These features work only in the built-in rule files. Rules that do not use
them keep the standard rule behavior.

### Byte regex dialect

```toml
regex = { dialect = "bytes-v1", pattern = 'a(?s:.{0,2})(X)' }
```

The table needs string `dialect` and `pattern` fields. Unknown dialects or
fields, case-colliding aliases, positional arrays, bad patterns and bad
capture indices fail to compile. A plain string `regex` keeps the Go dialect.

The byte dialect turns off Unicode by default and does not require valid
UTF-8. Alternation is leftmost-first, and empty matches are at byte
positions. Inline flags keep their byte-regex meaning, including explicit
Unicode scopes. Dots, negated classes and repeats consume bytes unless a
Unicode scope changes them. Matching runs on the original buffer, including
malformed UTF-8, with the full anchor and word-boundary context. The source,
nesting, NFA, working-set and cache limits still apply. The Go limit on
nested repeat counts does not apply.

`CompiledRule::regex()` returns the pattern source only. It does not
describe the dialect.

### Keywords in native rules

Rules that use `bytes-v1`, and every root and helper in a `buffer-v1`
relation, keep their keywords as written in the TOML, before Go
normalization:

- An empty keyword list, or an empty keyword, always lets the rule run.
- An ASCII keyword matches raw bytes with ASCII case folding.
- A non-ASCII keyword matches after Rust lowercasing of the whole buffer,
  decoded as lossy UTF-8.

So the ASCII keyword `accesskey` does not match `accessKey` through Unicode
folding, while `Key` matches `KEY`. Keywords that an extending configuration
adds to such a rule follow the same checks, after Go lowercasing. Each
keyword check reads only the buffer that its rule searches. The shared
prefilter still includes these keywords, but native rules do not use its
result. `keywords()` returns the normalized keywords and does not describe
this native behavior.

### Required relations in one buffer

```toml
[[rules]]
id = "rustleaks.example-parent"
regex = 'pair=([A-Z]{4})'
[rules.required]
contract = "buffer-v1"
edges = [
  { id = "rustleaks.example-predicate", relation = "same-candidate" },
  { id = "rustleaks.example-context", relation = "full-match-window", window = "5L" },
]
```

- The helper rules must exist in the composition. A rule selection or
  `disabledRules` that leaves out a helper of a reporting rule keeps the
  helper as a rule that does not report. The table needs a content regex,
  at least one edge, unique helper IDs, and exact contract and relation
  names.
- An extending configuration that sets `regex` on the rule removes the
  relation, so the rule becomes a plain rule with the merged keywords.
- `same-candidate` takes no window. The helper must match the same input
  buffer with the same start and end of the whole, untrimmed match. Helpers
  may use different captures of that match.
- `full-match-window` needs `window = "0"` (no line limit) or a positive
  number followed by `L`, without leading zeros. For `NL`, let the primary
  match start on line S and end on line E. A helper qualifies when its match
  starts on a line from `S - (N - 1)` to `E + (N - 1)`. Lines count LF bytes,
  so CRLF is one line break, and a trailing LF moves E.

Each input is its own buffer: the raw fragment, and each decoded segment at
each decode pass. A match cannot combine two decoded carriers, raw and
decoded text, or a decoded value with outer text. An occurrence that is
already in an outer buffer stays eligible at that earlier pass.

Captures come from the real match in the full buffer, including selected
leading or trailing newlines. A capture that does not take part rejects the
candidate; an empty capture that takes part is kept. Public match text still
trims surrounding newlines.

Helpers apply their own keyword, path, entropy and allowlist checks, and may
use `skipReport = true`. Helper dependencies are not evaluated recursively.
The public inherited-fragment flag cannot skip the declared relations.

The window formula follows the Kingfisher context API without options. It
does not claim to match Kingfisher's CLI or SDK association.

### Byte entropy

```toml
entropy = { algorithm = "byte-shannon-f64-v1", reject = "lt", threshold = 3.5 }
```

- The table needs exactly `algorithm`, `reject` and `threshold`, spelled this
  way. Thresholds are numbers from 0 to 8. `lt` rejects entropy below the
  threshold; `le` also rejects equality. Zero is an active threshold. The
  rule needs a content pattern.
- `byte-shannon-f64-v1` counts all 256 byte values, including UTF-8 and
  invalid bytes. It visits nonzero counts in ascending byte order, converts
  each count and the total length to binary64, and adds
  `-frequency * frequency.log2()` starting from positive zero. Empty input
  has entropy zero. Bit equality across platforms needs native evidence for
  each target, because `log2` can differ.
- The check runs before a finding is admitted. Reports keep the existing
  conversion to binary32.
- `CompiledRule::native_entropy()` returns the table. The older `entropy()`
  accessor returns zero for these rules.

Scalar `entropy = 3.5` keeps the standard behavior: character counts and `<=`
rejection, with zero meaning off.

### Secret predicates

A rule with a `bytes-v1` regex can add one `predicate` table. Predicates run
after entropy and before finding allowlists. They never change finding bytes,
spans, tags or decode depth. `native_predicate_algorithm()` names the
active algorithm.

The Mapbox segment predicate:

```toml
predicate = { algorithm = "base64url-segment-go-regex-v1", parts = 3, separator = ".", segment = 1, encodedMin = 23, encodedMax = 308, decodedMax = 231, regex = '''^\{"u":"[^"\\\x00-\x1f]+"\s*,\s*"a"\s*:\s*"[A-Za-z0-9]+"\s*\}$''' }
```

- Version one needs exactly three parts split by an ASCII dot and selects
  segment one (counting from zero). Bounds are positive with
  `encodedMin <= encodedMax <= 308` and `decodedMax <= 231`. The whole secret
  is limited to 926 bytes.
- The segment must be unpadded base64url; a length that leaves a remainder
  of one when divided by four is rejected. Nonzero unused pad bits are
  accepted, as in the source.
- The decoded bytes must be valid UTF-8 and match the whole Go pattern.
- Bad encoding, invalid UTF-8 or a bound violation rejects the candidate, and
  scanning continues. Kingfisher returns an error for invalid decoded UTF-8;
  this is a documented difference in error handling.

The base64 text predicate:

```toml
predicate = { algorithm = "base64-go-regex-v1", encodedMin = 8, encodedMax = 344, decodedMax = 256, regex = '''[^:]+:.+''', reject = '''[^:]*:password''' }
```

- The whole secret must be canonical standard base64 (`+` and `/`), with its
  padding or without it. Other bytes, nonzero unused bits, a length that
  leaves a remainder of one when divided by four, and padding on a length
  that is not a multiple of four reject the candidate.
- Bounds are positive with `encodedMin <= encodedMax <= 344` and
  `decodedMax <= 256`. `encodedMin` and `encodedMax` count the secret with
  its padding.
- The decoded bytes must be valid UTF-8, match the whole `regex` and not
  match the whole `reject` pattern. Both are Go patterns with the normal
  limits, and all six fields are required.
- `rustleaks.basic-auth-credentials` uses it to accept only `user:password`
  text after `Basic`.

The Vercel predicate has no settings:

```toml
predicate = { algorithm = "vercel-cl100k-ratio-v1" }
```

It accepts only a 60-byte ASCII capture of the form
`[vV][cC][kKpPaArRiI]_[A-Za-z0-9_-]{56}`, counts cl100k tokens, and accepts counts
above 24. This is the source condition `60 / token_count < 2.5`. The token
data, its sources, licenses and generator are described in the
[tokenizer data README](../../crates/rustleaks-core/data/README.md).

### Same secret from two rules

A rule file can list rule pairs that report the same secret:

```toml
[[overlaps]]
description = "A WorkOS key also fits the Stripe pattern"
keep = "rustleaks.workos-production-api-key"
drop = "stripe-access-token"
```

When both rules report the same file, commit, secret and exact secret range,
the `drop` finding is removed and the `keep` finding is reported. The filter
runs on the findings of one scanned fragment, after allowlists and before
redaction, with the generic filter. A finding in decoded text has no exact
secret range. It is removed when a `keep` finding in decoded text has the
same file, commit, start line, secret and tags and a location that
overlaps its own; the location of such a finding covers the encoded text
that holds it. Any
other finding without an exact secret range is never removed.

- `keep` and `drop` are rule IDs, and `description` is optional. Other fields
  are rejected. A rule with `generic` in its ID (ASCII case-insensitive)
  cannot be in an overlap, because the generic filter could remove the kept
  finding.
- At least one of the two rules is in the same rule file. The other can be a
  Gitleaks-based rule or a rule of another rule file.
- At build time both rules must exist and report findings (no
  `skipReport`). A pair is listed once in a policy, and no rule is both
  a `keep` and a `drop`, so every removed finding has a reported finding with
  the same secret.
- A rule selection keeps an overlap only when both rules are selected.
  `disabledRules` removes the rule and its overlaps, also when the extending
  configuration defines a rule with the same ID.
- A cancelled scan returns only the findings decided so far. A removed
  finding whose kept finding is not among them stays in the result.

Add a pair only when both rules can report the same credential and one of
them names it better, or both name the same provider. When both name the same
provider, keep the Gitleaks-based rule, so its ID and fingerprints stay. Do not add
a pair when the secrets differ, such as a prefix of a longer token. Keep
`INTENDED_REPLACEMENTS` in `tests/rule_precedence.rs` and the table in
[Built-in rules](../user/built-in-rules.md#findings-from-two-rules) equal to
the rule file entries, and add a case to `tests/rule_files/rule_overlaps.rs`.

### Matches over wrapped lines

A rule file can name a rule whose matches continue on the lines after them,
and the algorithm that reads those lines:

```toml
[[joins]]
description = "A Base64-encoded JWT that a Base64 encoder wrapped over lines"
rule = "jwt-base64"
algorithm = "base64-jwt-lines-v1"
```

After each match of the rule in the text as written, the algorithm reads the
lines that follow. When it takes lines, the match ends at the end of the last
one, and so does a secret that ended with the first line. The location, the
line and the allowlists then read the joined text. When the joined finding
is reported, the search for the next match of the rule goes on after it;
otherwise matches that start in the joined lines are searched as usual.
When it takes no line, the match stays as the regex found it. Decoded text
is not joined.

A join never changes whether a match is reported. The first-line candidate
is checked first: when entropy, a predicate, an allowlist or a stopword
rejects it, there is no finding, joined or not. When it passes and the
joined candidate does not, for example because an allowlist regex or a
stopword matches only a later line, the first-line finding is reported
without the join. So a candidate gets at most one extra check, and the regex
runs once.

- `rule` and `algorithm` are needed, and `description` is optional. Other
  fields are rejected. The rule can be in any rule file or in the
  Gitleaks-based rules, must have a Go-dialect regex, and has at most one
  join.
- An extending configuration that sets `regex` on the rule removes the join,
  since the algorithm reads the lines after a match of the built-in regex.
- `CompiledRule` has no accessor for the join.

`base64-jwt-lines-v1` joins a Base64-encoded JWT that a Base64 encoder
wrapped over lines:

1. The match has no `=`, ends at a line break (LF or CRLF), is W bytes long
   with W one of 60, 64 and 76, and decodes to JWT characters
   (`A-Za-z0-9-_.`).
2. The next line is taken when it is 1 to W standard or URL-safe Base64
   bytes, with `=` only as its last one or two bytes. Its length must not
   leave a remainder of one when divided by four, and its unused bits must
   be zero. It must decode to JWT characters, and the decoded text must then
   have at most four `.`, as a JWE has.
3. A line that starts with `ZXlK`, the encoded `eyJ` that starts a JWT
   part, is taken only when the text decoded so far has exactly one `.`, as
   its last byte. Otherwise it starts another token.
4. The join stops after a line shorter than W, a line with `=`, or 64 lines.
   A line without a line break after it is taken only at the end of the
   input, not at the end of a fragment whose end the next one repeats
   (`Fragment::continued_bytes` above 0).

It charges one work unit for the match and one for each line read.

A known limit: the algorithm cannot tell a later line of a token from a
line of Base64 of other text that holds only JWT characters. So after a
first line of W bytes, a line such as `aGVsbG8td29ybGQuZm9vX2Jhcg==`, the
Base64 of `hello-world.foo_bar`, is taken.

## Ordering and partial results

An engine keeps the engine's rule order (sorted by rule ID), match order,
generic and overlap filtering, redaction, exact raw spans and decoded-source
mapping. Rule file IDs cannot collide, but two rules can report the same
occurrence. Only the generic filter and the reviewed overlaps above remove
such findings.

A stopped scan stays partial and returns only findings from rules that
finished. The per-target byte limit skips a rule; it does not end the scan.

Rustleaks does not check whether a credential is live, does not revoke
credentials, loads no runtime plugins and uses no learned filters. Adding
any of these needs a concrete user need and a reviewed safety design.

## Changing the Gitleaks-based rules

The Gitleaks-based rules, `crates/rustleaks-core/default/gitleaks.toml`,
started from the Gitleaks default configuration and are maintained in place.
Do not edit `testdata/config-corpus/default-gitleaks.toml`: it is test input
for the configuration cases, not a copy of the shipped rules.

A change to the Gitleaks-based rules needs normal review, and:

- tests with expectations from the change's definition, including near
  misses that must stay findings;
- for an added allowlist, an update to
  `crates/rustleaks-core/tests/default_rules.rs`, which names the allowlists
  that Rustleaks adds;
- an update of `GITLEAKS_RULES_SHA256` and `BUILTIN_RULES_SHA256` in
  `rustleaks-core` and a regenerated quality baseline (see
  [Quality corpus](#quality-corpus));
- an update to
  [Gitleaks-based rules](../user/built-in-rules.md#gitleaks-based-rules)
  when users see the change, and a
  [changelog entry](../../CONTRIBUTING.md#changelog) under Default rule
  changes; and
- a measurement on a held-out set that was not used to design the change.

See [Approval boundaries](../../AGENTS.md#approval-boundaries) for a change
that makes Rustleaks miss a secret. Run these targets first:

```sh
bazelisk test //crates/rustleaks-core:default_rule_corpus_test
bazelisk test //crates/rustleaks-core:detect_corpus_test
bazelisk test //crates/rustleaks-core:allowlist_test
```

## Changing a rule file

### Choose where the rule goes

Use `rustleaks-providers-v1` for provider API keys and tokens,
`rustleaks-connections-v1` for passwords in connection strings and URLs, and
`rustleaks-extra-v1` for the small first-party set.

### Imported rules

Rules adapted from another scanner must:

- pin the source revision and the SHA-256 of the source file;
- record the license and attribution for each file, and keep the license text
  next to the rule file;
- record the original pattern, the source tests, every change made, and any
  source behavior that the rule does not support; and
- be rejected when Rustleaks cannot express the relevant behavior without
  leaving something out.

### Rule files and provenance records

Each rule file and its `<id>.provenance.json` are edited in place. To add
or change a rule:

1. Edit the rule in its TOML file.
2. Add or update its record in the matching `.provenance.json` when its
   source details change. `rustleaks-extra-v1` has no provenance file.
3. Update `BUILTIN_RULES_SHA256` in `src/config/mod.rs`. The
   `config_test` target fails and names the new value until it matches.
4. Check the rule files and provenance records:

   ```sh
   cargo xtask generate core-assets --check
   ```

The generator writes the tokenizer table, and `cargo xtask build-system-check`
runs its check. The check also fails in these cases:

- a rule file holds a field other than its title, rules and overlaps;
- a rule has no provenance record or more than one;
- a record names a rule that the file does not have; or
- a license hash in a provenance file differs from `LICENSE.betterleaks`,
  `LICENSE.kingfisher` or `LICENSE.veles`.

It never downloads or runs upstream code.

### Tests

Write synthetic positive cases, near misses, entropy boundaries, exact
locations, ASCII and Unicode differences, invalid bytes, allowlist cases and
overlap with the Gitleaks-based rules. Write the expected findings by hand. A rule
that reports the same secret as another built-in rule needs an `[[overlaps]]`
entry and a case in `tests/rule_files/rule_overlaps.rs`; see
[Same secret from two rules](#same-secret-from-two-rules).

| Test file in `crates/rustleaks-core/tests/` | Covers |
| --- | --- |
| `native_rules.rs` | `rustleaks-extra-v1` |
| `rule_files/provider_rules.rs` | `rustleaks-providers-v1` |
| `connection_rules.rs` | `rustleaks-connections-v1` |
| `rule_files/additional_coverage.rs`, `rule_files/format_coverage.rs`, `rule_files/special_coverage.rs`, `rule_files/association_coverage.rs`, `rule_files/remaining_verified_rules.rs` | Provider and connection rules added after the first import, with the cases in `tests/support/coverage_cases/` |
| `rule_files/shared_rule_deltas.rs`, `rule_files/contextual_rule_deltas.rs` | Delimiter companion rules in the provider rule file |
| `rule_files/rule_file_format.rs`, `rule_files/native_predicates.rs` | The rule file loader, byte regexes, relations, entropy and predicates |
| `rule_files/rule_overlaps.rs` | `[[overlaps]]` checks, the overlap filter and each reviewed pair |
| `token_endings.rs` | The shared terminal delimiters of the Gitleaks-based and provider token rules |

The tests under `tests/rule_files/` change rule file text, which only the
crate can compile, so they are part of the crate's unit tests. Bazel runs
them as their own target, `rustleaks_core_rule_files_test`. Run the narrow
target first:

```sh
bazelisk test //crates/rustleaks-core:rustleaks_core_rule_files_test
bazelisk test //crates/rustleaks-core:connection_rules_test
bazelisk test //crates/rustleaks-core:native_rules_test
```

Add `bazelisk test //crates/rustleaks-core:config_test` for a TOML, extension
or configuration loading change.

A new test file must be registered. See
[Testing](testing.md#adding-a-test).

### Quality corpus

The synthetic quality corpus in `testdata/quality-corpus/` scores every
built-in rule, as a scan uses them by default, and the rules in
`gitleaks.toml` alone on the same inputs. Its labels are written
independently of detector output. Regenerate and check it with:

```sh
bazelisk run //crates/rustleaks-eval:rustleaks_quality -- generate
bazelisk run //crates/rustleaks-eval:rustleaks_quality -- baseline
just quality-eval
```

Any edit to a rule file changes the baseline, which records a fingerprint
of each rule file. Regenerate it with the `baseline` command above.

Never change a label to improve a detector result. See the
[quality corpus README](../../testdata/quality-corpus/README.md).

### Notes for each rule file

These notes add to the steps above.

#### rustleaks-extra-v1

- Tests: `native_rules.rs`, with the rule file loader in
  `rule_files/rule_file_format.rs`.
- Edit `rustleaks-extra-v1.toml` by hand.
- A refresh needs a review of provider format changes, new independent test
  cases and a new run of the quality comparison. Nothing is downloaded.
- Quality evaluation: the [quality
  corpus](../../testdata/quality-corpus/README.md) compares every built-in
  rule with the rules in `gitleaks.toml` alone on the same inputs. It has
  Azure field orders, repeats, invalid bytes, percent-encoded wrappers,
  MongoDB percent-encoded user information, short passwords, templates and
  near misses. Sovereign Azure endpoints and MongoDB IPv6 inputs are
  positive gap cases, not negative examples.
- A change must show, in `just quality-eval`, no lost positives, no new
  alerts on reviewed negatives and no unreviewed duplicate alerts. The
  `mongodb-provider-overlap` case is a reviewed duplicate: a synthetic
  MongoDB password has the shape of a GitHub token. These cases are small
  structural controls, not a measure of accuracy on real data.
- Cite the `just quality-eval` report and its source and configuration
  identity in the pull request. A report that runs is not by itself an
  approval of the change.

#### rustleaks-providers-v1

- Tests: `rule_files/provider_rules.rs` covers the rules before the generated part, and
  the Alibaba, Slack access and xAI supplements. The other files are in the
  table under [Tests](#tests).
- The tests use synthetic positives, near misses, entropy boundaries, exact
  locations, ASCII and Unicode differences, invalid bytes, allowlists, old
  and new format unions, generic overlap and scan budgets. Some
  tests compare with fixed smaller rule compositions and check that existing
  specific findings stay. Fixtures are written by hand and never sent to a
  provider. The tests are a regression contract, not a measure of accuracy
  on real data.
- The 3 Rustleaks rule files and the Gitleaks-based rules give 575 rules,
  including 32 hidden helpers.
- The build checks that the provider provenance is consistent. Nothing is
  downloaded at build or run time.
- A refresh needs a review of source changes, exact provenance and license
  bytes, and an evaluation of changed predicates and overlaps.

#### rustleaks-connections-v1

- Tests: `connection_rules.rs` covers the 6 connection string forms, the
  libpq forms, the password-first, Oracle, SQLite and added URI scheme
  forms, the Go MySQL DSN, Oracle EZConnect, JAAS, SQL statement, `.netrc`
  and `.pgpass` forms, and quoted and braced controls. It also checks exact
  locations, bounds, ASCII and Unicode differences, stopwords and findings
  on the same line. Other cases cover adjacent connections, host-key
  boundaries, allowlists, generic and provider overlap, rule file
  composition, decoding and scan budgets. The generated rules are also covered
  by the coverage tests in the table under [Tests](#tests). These synthetic
  tests are a regression contract, not a measure of accuracy on real data.
- The generator check rejects added rule file fields, rules without one
  provenance record and license changes.
- A change needs a source review, new independent expected results and a
  [changelog entry](../../CONTRIBUTING.md#changelog).

### Documentation and review

- Add an entry under Default rule changes in the
  [changelog](../../CONTRIBUTING.md#changelog) for every rule that is
  added, removed or changed.
- When a rule is added or removed, update the rule counts by hand. They are
  in the rule file's `.md` file, in the table under
  [Rule files](#rule-files), in the total under
  [rustleaks-providers-v1](#rustleaks-providers-v1), and in the count
  assertions in `config.rs`.
- Update the rule file's `.md` file and the user
  [built-in rules guide](../user/built-in-rules.md) when its description
  changes.
- Run `just ci`. Run `just fuzz-smoke` when you change regex, decoder or
  predicate code.
- In the pull request, list the rule IDs, the source and license, the
  positive and negative cases, the overlap with existing rules, and the
  commands you ran.
