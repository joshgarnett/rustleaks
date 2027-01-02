# Engine internals

This page is for contributors who change the engine, the sources or the
limits. It explains how work and memory are counted, how cancellation works,
and how complete-target scanning is built. The limits that users see, and
what callers must do, are in [Resource limits](../user/resource-limits.md)
and [Complete scanning](../user/complete-scanning.md).

None of the limits below is a limit on total process memory (RSS) or on
wall-clock time. Many ordinary Rust allocations can still abort the process
when memory runs out.

## Scan control and budgets

`rustleaks-core` is synchronous. `Engine::scan_fragment` has no aggregate
scan budget or cancellation; it still applies `ScanOptions`.
`scan_fragment_controlled` takes a `ScanControl` with an optional
cancellation flag and a `ScanBudget`.

All budgets include their value and count one fragment scan:

| Budget | What it counts |
| --- | --- |
| Decoded bytes | Every successful decoded pass, before it is scanned |
| Work units | Fixed checkpoints for rules, decoders, keywords, matches, required rules and proximity checks |
| Finding records | Primary, auxiliary and projected required findings that are created |
| Finding payload bytes | The first owned byte fields of those records |
| Collected spans | Whole-match spans admitted from rules and decoders |
| Normalization bytes | Owned regex-normalized bytes and replacement offset maps |

A decoded pass charges one work unit for each segment of the previous pass
that a candidate overlaps. A candidate that overlaps none adds no unit beyond
its own, so decoder work grows with the number of candidates and overlaps,
not with candidates times earlier segments.

A partial outcome holds findings only from top-level rules that finished. It
carries a structured termination and the measured usage. A budget for one
fragment is not a budget for an operation split across many fragments. Using
the same budget for each fragment does not create an operation limit.

## Cancellation

Cancellation is cooperative. The engine polls it between bounded units of
owned work, including between decoder candidates and encoding transforms. One
regex search or one transform cannot be interrupted.

With a finite collected-span budget, each span is admitted before it is added
to the match list, and cancellation is polled between admissions. Without that
budget, match collection keeps its normal checkpoints. Work-unit and
finding-record budgets alone do not bound the temporary match list, so pair
them with source byte limits.

The final filter that removes generic-rule findings charges no work units.
With a cancellation flag it polls once for each finding it classifies and,
when any finding is generic, once for each finding it indexes. It then polls
once more for each finding, and before each comparison of a generic finding
with another finding. It does not poll while it sorts the index or looks up
the findings to compare with one generic finding.

A non-generic finding with the same commit removes a generic finding when
its secret contains the generic secret and, when both have an exact secret
range, its range contains the generic range, whatever line each match
starts on. When neither has an exact range, both must start on the same
line and the byte check decides. Two findings in decoded text must also
have overlapping locations: the location of a finding in decoded text
covers the encoded value that holds it. A finding with an exact range and
one without never remove each other.

The filter compares a generic finding only with the non-generic findings
with its commit that can meet the range part of that rule:

- A generic finding with an exact secret range is compared with the findings
  whose exact secret range contains its range. For each commit, the index
  sorts the exact ranges of the non-generic findings by start and keeps a
  tree of the largest range end over that order. A lookup finds the
  containing ranges without visiting the other findings. Many occurrences,
  each with one generic and one non-generic finding, cost one comparison
  for each occurrence.
- A generic finding without an exact secret range is compared with the
  findings without one that start on its line.

The comparisons for one generic finding stop at the first finding that
removes it. With a cancellation flag, the filter compares in list order. For
a generic finding with an exact range, it first takes every containing range
from the tree and sorts them by their place in the list. Without a
cancellation flag, the filter takes the containing ranges from the tree one
at a time, in the order of the tree.

The filter is not linear in every case. One generic range inside many
non-generic ranges costs one comparison for each of them until one removes
it, and so does a generic finding without an exact range among many findings
without one. With a cancellation flag, the lookup also visits every
containing range in the tree, whatever the number of comparisons. Only the
number of findings bounds these cases, so a caller that needs a ceiling sets
the finding-record budget.

When a scan is cancelled during the filter, a removed generic finding is put
back unless a finding that removes it is in the returned prefix. The first
finding in the list that removes it decides that: when it is outside the
prefix, so is every other one.

The same filter removes findings named by reviewed rule overlaps (see
[Rule authoring](rule-authoring.md#same-secret-from-two-rules)). It
charges no work units. When some finding's rule has an overlap, it indexes the
findings of kept rules by file, commit, secret and exact secret range, and
polls cancellation once for each finding it indexes and once for each finding
it checks. A finding is compared only with findings at the same index key.
When a scan is cancelled during the filter, a removed finding whose kept
finding is outside the returned prefix is put back.

File sources check cancellation before each read and before each fragment;
see [File fragments](#file-fragments). A blocking reader call cannot be
interrupted. The CLI `--timeout` is built on this, so it is not a hard
deadline.

## Regex compilation and caches

| Item | Limit |
| --- | --- |
| Pattern source | 1 MiB |
| Nesting | 4,096 |
| Go nested repeat product | 1,000 (Go dialect only) |
| Each compiled NFA | 256 MiB |
| Estimated PikeVM search working set | 256 MiB |
| Optional one-pass DFA | 1 MiB |
| Lazy DFA cache | 2 MiB for each direction, grows on demand |

These limits apply to each expression or component, not to the whole engine.

Core chooses a compiler stack by counting opening-parenthesis bytes in
the pattern passed to its backend, after translation for Go patterns. More
than 200 uses a new thread with a 32 MiB stack, which core joins before the
call returns. This is the only thread that detection starts. Otherwise
compilation runs on the thread that loads the configuration or runs the
first search. This is a byte-count heuristic, not a count of parsed groups
or nesting depth.

- The private meta backend applies the NFA limit to each NFA it builds,
  including the reverse NFA. A temporary forward NFA checks the PikeVM
  working set before any search cache exists. It is dropped before the meta
  engine is built from the same parsed expression.
- The built-in rule files skip the temporary forward NFA, which makes
  startup faster. The test `builtin_rules_pass_full_pattern_checks` runs the
  full check on all of that text. Other configurations, changed rule file
  text in the rule file tests, and replaced default text always get the full
  check.
- If the reverse NFA is too large, compilation retries without DFA
  acceleration, so the forward pattern is still accepted.
- The `bytes-v1` dialect has no separate repeat limit. The NFA and working
  set limits still bound its expansion.
- If the one-pass DFA fails to build, another capture engine is used. Full
  DFA construction is turned off, also under downstream feature unification.
- Without a `ScanScratch`, forward, reverse and fallback caches stay in each
  compiled expression's pool across scans. Each concurrent search can add a
  cache, and the pool never frees one. Clones of an `Engine` share the
  compiled expressions and their pools. With a `ScanScratch`, searches use the
  caches that it owns; see [Search caches per
  thread](#search-caches-per-thread). Pool bookkeeping and allocator overhead
  are not counted.
- Hostile input or large Unicode classes can make the lazy DFA cache thrash
  or give up. The search then falls back to bounded engines and finally to
  PikeVM. One search stays linear in input length for a fixed pattern, but the
  speedup is lost. There is no linear bound for an eager enumeration of every
  match.

## Search caches per thread

A `ScanScratch` holds search caches and buffers for one thread that scans many
fragments with `Engine::scan_fragment_with_scratch`. The outcome, including
usage, is the same as without it. The test `scans_with_scratch_match_scans_without`
in `crates/rustleaks-core/tests/engine.rs` checks this, also with a limit that
drops every cache.

- It creates a cache for an expression the first time its thread searches
  that expression, and keeps one cache for each expression.
- Every 16 fragments, it updates a size estimate for each cache searched
  since the last update. The estimate is the highest `Cache::memory_usage`
  reading so far, times 1.5. The reading counts the lazy DFA states in use,
  not the storage they were given, and a lazy DFA that clears its states
  keeps that storage. In tests the reading was 60 to 80 percent of the heap.
- When the estimates add up to more than the limit, it drops the least
  recently used caches until the total is at most three quarters of the
  limit. Dropping a cache frees it. The next search of that expression
  builds a new cache, which costs CPU time.
- `ScanScratch::new` uses a limit of 16 MiB and
  `ScanScratch::with_cache_limit` takes another one. The source runner gives
  each worker 128 MiB divided by the number of workers, and at least 8 MiB
  (`SEARCH_CACHE_BYTES` and `WORKER_SEARCH_CACHE_FLOOR` in
  `crates/rustleaks-sources/src/runner.rs`).
- It keeps the storage of the keyword pass's lowercased copy for the next
  fragment up to 256 KiB, and the recorded keyword offsets up to 8,192
  entries. Larger storage is freed when the fragment finishes.
- A scratch value can move between engines. It keeps the expressions it holds
  caches for alive until it drops them.

Caches that each thread owns cost no lock or shared counter on each search.
Without a limit, they can use more memory than the shared pool, because each
thread builds a cache for every expression it searches, while the pool holds
only as many caches as there are searches at the same time. A Git history
scan, whose workers often wait for Git, uses a few megabytes more for each
thread than with the pool.

Literal-anchor analysis runs once for every rule expression, and the result
is kept with the regex. Allowlist, path and native predicate expressions skip
it and the [required-literal](#required-literals) analysis, which only rule
expressions use. It keeps at most 32 literal-node choices for each of at most
8 branches, each choice with at most 64 literals of at most 64 bytes.
Enumeration spends at most 16,384 steps for each branch. Hitting a limit
drops only longer choices.

## Keyword automaton

On this page, native rules are the rules of the Rustleaks rule files that
use a `bytes-v1` regex or a `buffer-v1` relation. Native patterns are the ASCII keywords of the
native rules and the [required literals](#required-literals) of every rule.

The keyword automaton is separate from the regex engines. It holds the
keywords, then every native pattern that is not also a keyword (see [Native
rule costs](#native-rule-costs)), then the literals of [bounded leading
parts](#literal-anchored-search) that are neither, at most 256. It is a full
Aho-Corasick DFA when its patterns total at most 16 KiB and the lengths of
all their prefixes sum to at most 64 Ki bytes. Otherwise the builder chooses the kind, and that choice still
builds a full DFA for at most 100 patterns. These limits do not bound that
construction work.

At the 16 KiB limit, the DFA table is about 17 MiB, at most one kilobyte per
state. Building a state's row follows a failure chain for each byte class
without a transition, and the chain is no longer than the state's depth. Every
state is a keyword prefix, so the prefix limit bounds the sum of depths; a
long keyword counts quadratically. The automaton kind never changes which
keyword hits are reported.

With the built-in rules of 2026-11-24, the keywords of `gitleaks.toml` total
about 1.8 KB, their prefix lengths sum to about 9,300 bytes, and the longest
is 34 bytes. With every built-in rule the automaton has about 940 patterns
and its DFA uses about 2.3 MiB. With only the Gitleaks-based rules
(`gitleaks.toml`) it has about 510 patterns and uses about 0.6 MiB. These
figures change with the rules.

Each pass runs the automaton once over the Go-lowercased pass. Only keyword
patterns charge a work unit when found. Native patterns found in the same
search answer every native lookup for the whole pass, unless
a non-ASCII rune of the pass lowercases to ASCII. Only the Kelvin sign and
`İ` (U+0130) do; the test `only_two_non_ascii_runes_lowercase_to_ascii`
checks this. Otherwise each rune lowercases to one rune, and an ASCII input
byte is always a rune of its own, so an ASCII pattern occurs in the lowered
pass exactly where it occurs in the raw pass ignoring ASCII case.

After the search, a pass visits only the rules
whose keyword gate can open: rules without keywords, rules with a keyword
found in the pass, and native rules. A native rule that the keyword miss
check in [Native rule costs](#native-rule-costs) would skip is not visited
either, and the pass charges its units in rule order before the next visited
rule. Rules run in the same order as in a
scan that visits every rule, so findings, usage and the point where a budget
stops the scan do not change. Cancellation stops at the same point when the
signal is polled once per work unit. A signal that only reads its state is
polled once for the charged units, so cancellation that arrives during them
can stop the scan at a later checkpoint. The test module
`engine::rule_index_tests` compares the two.

## Required literals

When the engine is built, each rule's expression is analyzed for up to four
small sets of ASCII literals such that every match contains a literal of each
set, ignoring ASCII case. The first set is the best one for the whole
expression; the others come from separate parts of a top-level concatenation.
For `lob-api-key`, the sets are `live_` or `test_`, and `lob`. A set that
only repeats the rule's keywords is left out, since the keyword gate already
checks it. After the keyword gate passes, a buffer that lacks every literal
of some set skips the expression, which could not match there.

Only ASCII literals and ASCII classes count, because Unicode case folding can
add non-ASCII forms such as the Kelvin sign for `k`. Invalid UTF-8
normalization keeps ASCII bytes, so the raw bytes give the same answer as
the normalized ones. The check charges no work. A skipped search charges no
normalization bytes, so usage can be lower than without the check, never
higher.

## Scan-local buffers

These buffers live only for one scan, except that a `ScanScratch` keeps the
storage of the lowercased copy and the keyword offsets for the next scan, up
to the sizes in [Search caches per thread](#search-caches-per-thread). None of
them is kept in the engine.

- The newline index of the original fragment is built only when a finding
  needs a location. It is reused across decoded passes and required rules.
- The first pass borrows the original fragment. Each decoded pass owns its
  output buffer.
- The Go-dialect path normalizes each pass's bytes for regex
  matching at most once, lazily, after its gates.
- Native buffer-local rules normalize a buffer only when a Go content matcher
  needs it, and share it with the primary's Go helpers. Byte matchers borrow
  the raw input without normalization.
- Path, allowlist and trimmed-secret searches keep their own haystacks.
- Keyword folding for the prefilter runs when the prefilter exists. Its
  bytes are not read after the keyword pass. ASCII folding matches Go;
  other characters and malformed bytes keep the pinned Go Unicode behavior.
  This allocation is not counted as normalization bytes. The prefilter also
  includes keywords of selected native rules, so a selection of only byte
  rules can still allocate a full lowercase view.

## Literal-anchored search

Rules whose prefix shape is proven at compile time use anchored search.
The proof is in `crates/rustleaks-core/src/regex/literal_anchor.rs`. There
are two shapes, and alternations of them:

- Bounded repetitions of one class, then a literal, as in the template
  `(?i)[\w.-]{0,50}?(?:key|token)...` of many Gitleaks rules. One anchored
  search starts where the class run before an occurrence of the literal
  begins.
- A bounded leading part of 1 to 4 bytes, which may hold look-around, then
  a literal of at least 3 bytes, as in `(?:^|[;=]|\b)(?:server|host)...` of
  the connection rules. An anchored search starts at the occurrence, and at
  each of the bytes before it that can start the leading part. When an
  expression has an unbounded repetition, it must repeat one position, so
  that the attempts can be charged as below.
- An alternation of at most 8 branches, each of one of these shapes, as in
  `atlassian-api-token`, whose branches are a keyword template and
  `\b(ATATT3...)`. A branch may start with its literal when another branch
  does not. A group alternation at the start, after look-around only, is
  split with the rest of the expression, so `\b(?:X|Y)T` is read as
  `\bXT|\bYT`. Each branch offers starts from the occurrences of its own
  literals, and the search tries all of them in ascending order with an
  anchored search of the whole expression. An attempt is charged the
  farthest reach of any branch.

It serves pure-ASCII passes, and other passes when three things hold:

- The pass is valid UTF-8.
- Lowercasing keeps every character's byte length.
- The pass has neither U+017F nor U+212A, and the rule's leading class or
  part and its literals match no other non-ASCII character.

U+017F and U+212A are the only non-ASCII characters that case-insensitive
matching pairs with ASCII letters. Under these conditions pattern offsets
are raw offsets and the start of every match is ASCII.

- The literals that a rule's search starts from must be patterns of the
  [keyword automaton](#keyword-automaton): keywords of any rule, or native
  patterns such as [required literals](#required-literals). So `lob` of
  `lob-api-key`, whose keywords are `test_` and `live_`, is a required
  literal that the automaton finds. The automaton also finds the other
  literals of bounded leading parts, such as `data ` of `data[\t ]+source`.
  In a bounded branch of an alternation, a pattern of at least 3 bytes that
  starts a literal also finds it: the keyword `atatt3` finds `atatt3x` and
  the other literals that run on into the token.
- The keyword pass records the start of each hit for the patterns that these
  rules use. For a haystack of `len` bytes, each pass records at most
  `len / 64 + 1` offsets per pattern and `len / 16 + 1` across all patterns.
  A rule with a pattern past either limit uses the unanchored search.
- Recorded offsets stay until the next pass starts. Vector capacity is reused
  across passes and released when the fragment finishes, unless a
  `ScanScratch` keeps it. These are length limits, not heap limits.
- On an ASCII pass, a pattern hit is skipped when the bytes a match must have
  soon after it are missing, such as one of `= > : | ? , ]` within 23 bytes
  after the keyword for `generic-api-key`. No match can use such a hit.
- Anchored search charges an upper bound on the bytes each attempt can scan.
  On an ASCII pass the bound counts one byte per character. On other passes
  it counts UTF-8 lengths and treats every non-ASCII byte as one the
  unbounded part can consume. For a bounded leading part, the bound is where
  the attempt would hold one byte more outside its unbounded repetitions
  than a match can have. When the charges exceed four times the
  haystack length, it keeps the matches found so far and finds the rest with the
  unanchored search, from the end of the last of them. The unanchored search
  reads the haystack forward and each match again in reverse. When the
  attempts would exceed the allowance even at their smallest charge, the
  unanchored search runs from the start. Both paths return the same matches
  and the same keyword work charge.
- With a finite collected-span budget, the engine uses the exact unanchored
  collector. Without that budget, span usage is the same on both paths:
  the anchored path collects each match once, including those it keeps when
  it falls back.

Invalid UTF-8 and other non-ASCII passes that fail these conditions use the
unanchored search.

## Search after a match

A rule's matches are found left to right, each search starting at the end
of the match before, as in Gitleaks. A match can end with the start of
another: in `["auth", "access_token", "<value>"]` the keyword rule matches
`auth` with `access_token` as its secret, which entropy rejects, and the
search goes on after it. So `report_match`, which `detect_rule` calls for
each match, searches once more after it, from the start of its secret
(`content_finding` reports where the secret is, also for a candidate that
it rejects). A match found there is
kept only when it ends before the next match of the first search, on the
line where the match it follows ends, and at most `RESTART_WINDOW`, 4,096
bytes, after that match. A search runs only when one of the rule's keywords
occurs in that window, and at most
`MAX_RESTARTS`, 8, such searches follow one match. A finding of such a
match whose secret starts inside a secret that an earlier match of the
same place reported is dropped. `GoRegex::find_in_normalized` does the
bounded search; look-around assertions still see the bytes around it.

## Joined matches

A rule with a `[[joins]]` entry (see [Rule
authoring](rule-authoring.md#matches-over-wrapped-lines)) has each match in
the text as written passed to its join algorithm before `content_finding`.
Decoded passes are not joined. When the algorithm takes lines,
`content_finding` gets the end of the last one. It checks the first-line
candidate as usual, and then, in `admitted_entropy`, the joined one, whose
match, location and line end there and whose secret ends there when the
first-line secret ended with the first line. The joined candidate is
reported when it passes, and the first-line one otherwise. No search from
the secret follows a joined match. When `report_match` reported the joined
candidate, a later match of the first search that starts before the joined
end is dropped. When such a match runs past the end, `match_after_join`
searches once from the joined end, up to the start of the next match. `base64-jwt-lines-v1` reads at most 64 lines of at most 78
bytes each (76 and a CRLF) and charges one work unit for the match and one
for each line.

## Normalization

Invalid UTF-8 normalization stores one offset checkpoint per replaced source
byte, not one index per normalized byte. Valid UTF-8 runs are copied in bulk.
Each malformed byte becomes one replacement character, and every reported
span refers to the original bytes. Ordered whole matches use a local cursor
with a short linear step and a binary search for larger jumps. Capture offsets
use separate binary lookups.

Rule searches normalize; the decoder does not. Its candidate scanner reads
raw bytes, since every class in its pattern is ASCII. Normalization is
admitted before allocation. Valid UTF-8 stays borrowed. An
input of T bytes with I invalid bytes charges `T + (2 + sizeof(usize)) * I`
when normalization is needed. Each separate normalization charges again. On a
64-bit target, input that is all invalid charges 11T.

Backend caches and the lowercase, newline-index and decoder buffers are not
counted. Decoder span admission bounds the number of candidates, not
allocation bytes. Decoded-byte admission happens after each transform. The
decoder keeps each accepted decoded value for the rest of the fragment, keyed
by its encoded bytes. A candidate that decodes to nothing is not kept.

## Filtering caches

Original-source helpers cache the last allow-marker result by exact byte
range, and reuse a covered suffix for trailing CR and LF lookups. Each rule
pass keeps one line-regex result per evaluated allowlist slot, keyed by the
exact slice and predicate identity. Secret-dependent checks still run for
every candidate. These caches end with their fragment or rule pass, before
decoded bytes are replaced. Work and cancellation checkpoints keep their
order.

## Finding payload

Finding-record and payload admission is atomic. It happens before the engine
copies owned finding fields, including line context, metadata, tags and
required projections. The counter measures the first copy, even when a later
filter drops the record. It does not measure vector capacity, struct storage,
allocator overhead, report output or later field changes.

For admitted payload P and R records:

- retained logical fields after redaction are at most `9P + 24R`;
- with session fingerprints, at most `10P + (D + 27)R`, where D is the number
  of decimal digits in `usize::MAX`; and
- a safe bound for temporary fields across those steps is
  `12P + (4D + 33)R`.

These formulas leave out source buffers, configuration, regex and decoder
scratch, and links to findings. Callers that add more data must bound it.

A native rule whose edges all have window `0` shares one helper list across
its findings in a buffer. That list counts once in P and R, not once for each
finding. `Finding::add_required_findings` and
`Finding::without_detected_secrets` copy a shared list into the finding they
change. Those copies are outside these bounds.

Each finding charges its complete physical line. Dense findings on one long
line can use the payload allowance quickly, even for a small input. After
admission, findings on the same original line of at least 4 KiB share one
immutable copy. A fragment-local cache holds one weak reference, so it does
not keep the line alive after the findings are dropped. A revisited line can
miss this one-entry cache. Public clones and session snapshots still copy the
line, and redaction can create separate lines.

## Native rule costs

- Byte entropy uses a fixed 256-entry `usize` histogram and one pass over the
  secret, then at most 256 binary64 terms. It allocates nothing per
  candidate. One calculation cannot be interrupted. Rejected candidates use
  no finding record or payload budget.
- `buffer-v1` relations borrow each decoded segment's bytes and keep
  coordinates inline with admitted candidates. There is no scan-wide
  candidate registry. The Go-normalized buffer is shared by the primary and
  its helpers and released after projection.
- Native keyword metadata is kept only for `buffer-v1` roots and helpers and
  for `bytes-v1` rules. It counts toward the 8 MiB limit on rule text in a
  rule selection (`CompiledConfig::MAX_SELECTED_BYTES`, used by
  `--enable-rule`).
- The per-target byte limit applies to each native input buffer on its own.
- Native keyword checks have a work checkpoint each. The ASCII keywords of
  every native rule and the [required literals](#required-literals) of every
  rule are native patterns. For a whole pass, the keyword automaton answers
  them (see [Keyword automaton](#keyword-automaton)). Otherwise, as for a
  decoded segment, one ASCII case-insensitive automaton over the native
  patterns runs at most once per native input buffer on the raw bytes, stops
  once every pattern has been seen, and is indivisible like one regex search.
  It is a contiguous NFA, several times smaller than a DFA, because it runs
  only on these buffers.
- When the keyword automaton already answered a pass and none of a reporting
  native rule's ASCII keywords occur, the engine charges what the keyword
  checks would charge, in the same order, and skips the rule's detection
  path. The first keyword check on a buffer charges the input length, and
  every rule's ASCII keyword check then reads the shared result. Unicode searches share one lowercase string
  per buffer. Building it charges two input lengths, and each search charges
  the folded length.
- Native line coordinates count newlines from the end of the previous
  admitted candidate in the same input, one work unit per byte counted, with
  no newline index. When matches arrive in order, which they do, one rule's
  candidates in one input cost at most the input length in total.
- A native candidate and each nested required projection use the normal
  finding-record and payload budgets. All buffers for one rule must finish
  before the rule publishes findings in a decode pass.
- Relation checks do not compare every primary with every helper. When all
  edges of a rule have window `0`, every helper in the buffer relates to every
  primary. The helper list is then projected once, charged one work unit,
  one record and its payload for each helper, and shared by all primaries.
  Each primary charges one work unit for each edge. With a line window or
  `same-candidate`, helpers arrive in match order, and a binary search finds
  the helpers that can relate to a primary. Each primary charges one work
  unit for each edge and for each helper in that run, and one record and its
  payload for each projected helper, which is copied.
- On the shared path, a primary charges the work units for all its edges
  together, before the shared list is built. The list then holds and charges
  helpers in edge order: all helpers of the first edge, then all helpers of
  the next. Near a budget limit, the order decides only which budget kind
  the termination reports. A rule that stops early publishes no findings
  either way.
- Work and memory in the engine grow with primaries plus helpers when all
  edges have window `0`, and with primaries plus projected helpers for line
  windows and `same-candidate`. Each finding still lists every related
  helper, so a caller that reads `required_findings()` on every finding, such
  as verbose CLI output, reads primaries times helpers entries when all edges
  have window `0`.
- The Mapbox predicate rejects secrets above 926 bytes, accepts at most 308
  encoded and 231 decoded bytes, and uses 539 bytes of fixed buffers. It
  charges one work unit before decoding and one before matching. These checks
  do not use the decoded-byte budget or change the decode depth.
- The base64 text predicate rejects secrets outside its encoded bounds, at
  most 344 bytes, accepts at most 256 decoded bytes, and uses 600 bytes of
  fixed buffers. It charges one work unit before decoding and one before
  its two whole-text matches. These checks do not use the decoded-byte
  budget or change the decode depth.
- The Vercel predicate checks exactly 60 bytes and borrows a 470,103-byte
  generated table. Its scratch is 61 byte offsets and 60 u32 ranks, 301 bytes
  in total. It allocates nothing and has no global setup. It makes at most 121
  work checkpoints. One merge step scans at most 59 ranks and makes at most
  two binary searches over 34,471 keys of at most 48 bytes.

## Source runner budgets

`rustleaks-sources` is not published. Its `SourceRunner` reads a source in
fragments and scans them on worker threads. `SourceRunner::new` and
`SourceRunner::default` have no scan limits. `with_budget` installs a
`SourceBudget` with limits for fragment size, total original bytes, fragment
count, retained issues, and per-fragment (`per_fragment`) and operation
(`aggregate`) engine budgets:

```rust
use rustleaks_core::ScanBudget;
use rustleaks_sources::{SourceBudget, SourceRunner};

let runner = SourceRunner::new(4, 8)?.with_budget(
    SourceBudget::unlimited()
        .max_fragment_bytes(1024 * 1024)
        .max_original_bytes(128 * 1024 * 1024)
        .max_fragments(10_000)
        .max_issues(100)
        .per_fragment(
            ScanBudget::unlimited()
                .max_decoded_bytes(1024 * 1024)
                .max_work_units(100_000)
                .max_finding_records(1_000)
                .max_finding_payload_bytes(8 * 1024 * 1024)
                .max_collected_spans(10_000)
                .max_normalization_bytes(16 * 1024 * 1024),
        )
        .aggregate(
            ScanBudget::unlimited()
                .max_decoded_bytes(32 * 1024 * 1024)
                .max_work_units(10_000_000)
                .max_finding_records(10_000)
                .max_finding_payload_bytes(64 * 1024 * 1024)
                .max_collected_spans(100_000)
                .max_normalization_bytes(128 * 1024 * 1024),
        ),
)?;
```

- All limits include their value; zero is valid. Each finite operation engine
  limit needs a finite per-fragment limit of the same kind.
- The limits are not a heap quota. They do not interrupt one engine step,
  and they cannot make a custom source check its cancellation flag. For a
  source that has no natural end, set original bytes, fragment count, issues
  and engine limits together.
- Before a scan, the runner reserves the full per-fragment allowance in every
  operation dimension at once. After the scan it charges the measured usage
  and returns the rest. When a reservation does not fit while other scans
  run, workers wait; then a worker may use the exact remaining capacity. So
  concurrency can drop near exhaustion. Usage never exceeds an operation
  limit, and workers do not get extra allowance each.
- Original bytes and fragment count are admitted before queueing, so they
  include fragments later dropped. `scanned_bytes` counts admitted fragments
  without errors, not proof that detection finished. `SourceOutcome::usage`
  separates admitted and completely scanned fragments. Engine usage includes
  partial scans whose findings are discarded.
- Finding records are charged before session suppression, so an operation
  finding-record limit also bounds retained findings across workers.
- The first exhausted budget stops production, cancels running scans,
  discards queued fragments and joins every worker. The outcome holds
  `SourceTermination::BudgetExceeded` with scope, resource, limit, consumed
  units and the rejected request. Equal fragment and operation limits are
  reported as the fragment limit. Reaching an issue limit is allowed;
  rejecting the next issue ends the run as incomplete.
- Scans that already hold a reservation can use more units before they see
  the cancellation. They always stay within the shared limit. The final
  totals are in `SourceUsage`.
- Worker panic wins over cancellation, which wins over budget termination. A
  separate source error stays visible. A panic keeps that scan's full
  reservation charged and marks usage inexact. Dimensions without an
  operation limit have unknown extra usage. The panicking worker's batch
  can be lost. The caller's cancellation token is never changed by the
  runner.
- At most `queue_capacity + workers + 1` fragments without errors are held by
  the scheduling path. Source adapters can hold more data, so their own limits
  still apply. Issue limits count issues, not message length.
- `SourceRunner::default` uses one worker and one queue slot. For the
  workers and queue of the `rustleaks` command, see [CLI threads and
  memory](#cli-threads-and-memory).
- The queue is one locked first-in, first-out list. A worker locks it only to
  take a fragment. While the list is empty, an idle worker parks its thread
  without holding a lock. A new fragment wakes one parked worker, and that
  worker wakes the next one if more fragments wait, so the producer pays for
  at most one wake-up at a time. A producer that finds the queue full checks
  it again without the lock. The producer is woken by the first fragment
  taken after it saw the queue full, or by a worker exit, and checks for
  cancellation every 100 microseconds while it waits. The code is
  `JobQueue` in `crates/rustleaks-sources/src/runner.rs`.
- A complete run returns findings in producer order, the same as one worker.
  After a budget stop, the returned subset and its order depend on
  scheduling.

## CLI threads and memory

This section is the one place for the thread defaults of the `rustleaks`
command and the memory that each one adds. The user guide gives the
summary in [Detection
threads](../user/resource-limits.md#detection-threads).

| Item | CLI value | Code |
| --- | --- | --- |
| Detection threads (workers) | `--jobs`, then the profile `workers` key, then `std::thread::available_parallelism` up to 12, or 1 when that fails | `MAX_DEFAULT_JOBS`, `default_runner` |
| Runner queue | Without a profile, one slot for each worker, up to 1,024. With a profile, `queue_capacity`. | `MAX_DEFAULT_QUEUE_CAPACITY` |
| `git log` processes for history | One for each worker, up to 6 | `MAX_GIT_HISTORY_PROCESSES` |
| Directory reader threads | One for each worker, up to 2 | `MAX_READ_THREADS` |

The constants are in `crates/rustleaks-cli/src/run.rs`. Their doc comments
give the reason for each default; the measurements follow below. Memory that
grows with these numbers:

- The runner holds at most `queue_capacity + workers + 1` fragments. See
  [Source runner budgets](#source-runner-budgets).
- Each `git log` process maps the pack files and keeps its own caches, from
  hundreds of megabytes to more than 2 GB for large histories. The output
  that waits for the parser is bounded; see [Git history
  processes](#git-history-processes).
- For R reader threads, the reader stage holds at most 9R fragments and R
  read buffers of the chunk size plus the read-ahead. See [Directory reader
  threads](#directory-reader-threads).
- Each worker keeps its own regex search caches: a forward and a reverse
  lazy DFA cache of up to 2 MiB each for every expression it searches, plus
  smaller fallback caches. These are most of the memory that grows with the
  scan. The workers share an estimated 128 MiB, and each keeps at least
  8 MiB; see [Search caches per thread](#search-caches-per-thread). At the
  end of a one-worker scan of the gitlab tree with every built-in rule, the
  caches read about 34 MB. With 12 workers, each one's limit is about
  10.7 MiB, so it drops and rebuilds caches that it has not used recently. A
  [required literal](#required-literals) or keyword that rules out a buffer
  means that expression is not searched and its caches stay small.
- These numbers were measured on 2026-11-25 on an Apple M5 Ultra with
  macOS 27.2.1, with an optimized build and the median of three runs, for a
  `dir` scan of the gitlab tree (691 MB) with every built-in rule. Peak RSS
  was about 95 MB with one detection thread, 177 MB with 4, 211 MB with 12
  and 285 MB with 24. At 12 threads, the limit costs about 5 percent more
  instructions than keeping every cache, which peaked at about 340 MB.

The figures in this paragraph were measured on 2026-11-19 on a Mac with 36
logical CPUs. With 12 detection threads, history scans of six public
repositories, from 5,000 to 100,000 commits, took 0.3 to 0.6 times as long
with 6 Git processes as with one. All Git processes together used about as
much memory as one Git process for the whole history, or less. Rustleaks
itself used up to about 0.45 GB more, because more fragments waited for the
workers and more Git output waited for the parser. On the same host, `dir`
scans of large public repositories were within 4 percent of their best time
at 12 threads and used about half the memory of 36 threads. A folder of
100,000 small files was no faster with more than two threads.

With one detection thread, a second reader thread was measured on
2027-01-02 on the same host, with a warm cache, the median of five `dir`
scans and an optimized build. It made scans 4 to 9 percent faster on the
linux and gitlab trees, 27 percent faster on the typescript tree and
42 percent faster on the folder of 100,000 small files. It made the django
tree and a 128 MiB synthetic tree no faster. It used 10 to 26 percent more
CPU time on each of them, mostly system time, and the same peak RSS within
3 MB. Users pass `--jobs 1` to limit CPU time, so it keeps one reader.
Linux hosts were not measured.

## C ABI threads and limits

The C ABI in `crates/rustleaks-ffi` sets these defaults for the Go and
Python bindings, and the Node addon uses the same code:

| Item | Value | Code |
| --- | --- | --- |
| Input size | 10,000,000 bytes, inclusive. A longer input is an error before any byte is read, never a skipped scan. | `DEFAULT_MAX_INPUT_BYTES` in `src/handles.rs` |
| Finding records | 100,000. No other budget is set by default. | `DEFAULT_MAX_FINDING_RECORDS` |
| Workers | `RUSTLEAKS_OPTION_WORKERS`, or one per available CPU up to 12, or 1 when that fails | `default_workers` |
| Search caches | 128 MiB divided by the workers, at least 8 MiB, for each pooled scratch value. The pool keeps one value for each worker. | `cache_limit` |
| Threads | One thread for each engine build, and one scan thread for each worker unless `RUSTLEAKS_OPTION_SCAN_ON_CALLER_THREAD` is set, each with an 8 MiB stack | `SCAN_STACK_BYTES` in `src/threads.rs` |
| Deadline and cancel handle | Checked before the scan starts, also after it waited for a scan thread, and at every poll, between engine work units. A scan that is cancelled or past its deadline before it starts returns that termination with zero usage. The deadline reads the clock at each poll. | `EngineInner::run` in `src/handles.rs`, `ScanSignal` in `src/cancel.rs` |
| Scan path | At most 32,768 bytes. A longer path is an error before the scan. | `MAX_PATH_BYTES` in `src/abi.rs` |

The Node addon changes these:

| Item | Value | Code |
| --- | --- | --- |
| Threads | No dedicated engine or scan threads. Core may use a joined regex compiler thread as described below. The addon sets `RUSTLEAKS_OPTION_SCAN_ON_CALLER_THREAD`, so engine builds and scans run on Node's thread pool, whose threads have an 8 MiB stack. | `options.rs`, `glue.rs` in `src/node/` |
| Workers | One per CPU that the process may use, up to the pool size and 12. `workers` above 256 or the pool size is a `RangeError`. | `bindings/node/src/options.ts` |
| Result buffer | 64 MiB by default (`maxResultBytes`). The packer adds up the size first and fails with the result-size error before it allocates. | `DEFAULT_MAX_RESULT_BYTES` in `src/node/options.rs`, `src/node/pack.rs` |
| Waiting byte inputs | 64 MiB for each engine (`maxQueuedBytes`). A byte scan that would wait and go over is a `BusyError`; a waiting text scan is not counted. | `bindings/node/src/engine.ts` |
| Deadline | Fixed when the scan is called, so time spent waiting for a worker and for a pool thread counts. | `bindings/node/src/engine.ts`, `src/node/glue.rs` |

The [compiler stack heuristic](#regex-compilation-and-caches) leaves some
patterns on the calling thread. A Go program on musl calls C on
threads with a 128 KiB stack. That is why the library uses its own threads.
On an Apple Silicon Mac on 2026-11-27, an unoptimized build needed 512 to
768 KiB of stack to build an engine and scan with a rule of 200 nested
groups. It needed 128 to 192 KiB to scan with every built-in rule. An
optimized build needed 48 to 64 KiB and 16 to 24 KiB. The test
`a_rule_with_200_nested_groups_builds_and_scans_on_a_128_kib_stack` checks
the first case from a 128 KiB thread.

On the same host and date, in an optimized build, a scan of 1 KiB of
ordinary text with every built-in rule took about 3 microseconds. Handing a
scan to a scan thread and back took about 3 microseconds more. A wrapper
whose calling threads have large stacks can set
`RUSTLEAKS_OPTION_SCAN_ON_CALLER_THREAD` to save the hand-off.

A deadline or a set cancel handle stops a scan only at the next poll, and
core polls between work units: once for a run of units that it charges
together, because the signal only reads state (see
[Cancellation](#cancellation)). One long step runs to its end first, such
as one pattern search or the keyword pass over a large input. On an Apple
Silicon Mac on 2026-11-27, a 9 MB input of ordinary words with every
built-in rule and a 1 ms deadline stopped with
`RUSTLEAKS_TERMINATION_DEADLINE` after about 90 ms, close to the 99 ms of
the whole scan. The signal reads the clock at
every poll; that costs tens of nanoseconds, and no poll interval could
shorten a single long step.

## Startup memory of the built-in rules

Measured on 2026-11-22 on an Apple M5 Ultra with macOS 27.2.1 and an
optimized CLI, an empty scan (`rustleaks stdin < /dev/null`) reached a peak
RSS of about 31 MB with every built-in rule and about 16 MB with
`--config crates/rustleaks-core/default/gitleaks.toml`. The heap footprint
peaked at about 22 MiB and 9 MiB. Most of the difference comes from the 325
rules of the Rustleaks rule files and their allowlists. The memory goes to:

- Compiled rules. Each expression keeps its pattern text and its literal
  analysis until its first search, which builds its matcher. Expressions
  selected for the larger compiler stack build at load.
- The keyword automaton, about 2.3 MiB (see [Keyword
  automaton](#keyword-automaton)). Each rule with ASCII keywords also keeps
  a small automaton of its own keywords, built at its first search after a
  match and kept for the engine's lifetime.
- The compiled configuration: IDs, descriptions, patterns, keywords and
  allowlist entries. The CLI keeps two copies, one in the engine and one for
  path filtering and reports, about 2 MiB each.
- Work while loading: parsing `rustleaks-providers-v1.toml` (about 590 KB)
  and every rule expression. A built-in allowlist or path expression is
  parsed only when its matcher is built. This memory is freed, but the allocator
  keeps most of it, so peak RSS stays near the highest point of loading.

## Git history processes

`GitSource::history_processes` sets how many `git log` processes may read
history at the same time. The default is one. The `rustleaks` command uses
one for each detection thread, up to 6 (`MAX_GIT_HISTORY_PROCESSES` in
`crates/rustleaks-cli/src/run.rs`). The code is in
`crates/rustleaks-sources/src/git/history.rs`.

Before a history or `--staged` scan, `GitSource::visit` in
`crates/rustleaks-sources/src/git.rs` runs
`git rev-parse --show-object-format` to choose the SHA-1 or SHA-256 empty
tree for `-c attr.tree=`, which keeps `.gitattributes` from hiding text
files as binary. Any other output or a failure selects the SHA-1 name, and
the scan command then reports a real failure itself. These commands run
without `GIT_ATTR_SOURCE`, which would take precedence.

With more than one, and with the default history options, `visit` in
`history.rs`:

1. Runs `git config --get format.pretty`, which must exit with 1. One process
   writes a blank line between two shown commits in the default format; a
   `tformat` or `oneline` format ends each commit instead.
2. Runs `git rev-list --full-history --all` on its own thread. Without a
   pathspec, `git log` shows each commit the same way whether or not it walks
   the history, so `git log --no-walk=unsorted` gives each listed commit the
   same text as the default `git log`. The list must succeed, write no
   standard error, and hold only hexadecimal object names of one length.
   Checking the names also keeps option text out of `--stdin`, which accepts
   options.
3. Splits the list into batches of 250 consecutive commits as it arrives.
   `GitSource::history_batch_commits` sets another size. A list of one batch
   uses one process.

If a check fails, the history uses one process. `--log-opts` with a value,
`--staged` and `--pre-commit` also use one process, because options such as
a path, `--follow`, `--reverse` or `-n` change which commits Git shows or
how it shows them.

Batches start once the list holds two of them, while `git rev-list` still
runs. Until the list has passed every check, the parser keeps the events it
would publish, with the cancellation polls between them, up to 32 MiB of
fragment bytes, and then waits for the list. When the list succeeds, the
kept events are published in order and the polls repeated, so a callback
that stops or cancels the scan ends it at the same record as one process.
When the list fails, the kept events are dropped, the batch processes are
stopped, and one process reads the history, unless the scan was cancelled or
a batch process could not be stopped. A batch failure before the list
has ended waits for the list: if the list succeeds, the kept events are
published and the failure is reported, as one process would.

Starting batches early saves time and costs memory. On 2026-11-25, on an
Apple M5 Ultra with 12 detection threads, a scan of the rails history took
about 9 percent less wall time than one that waits for the list. Its peak
memory was about 30 MB higher.

`visit` starts one thread for each process. Each thread takes the next
batch, writes its commit names to the standard input of
`git log -p -U0 --diff-filter=tuxdb --no-walk=unsorted --stdin` (with the
same safety options as the default history), and passes
the output in pieces of 256 KiB. The calling thread feeds the batches in list
order to one `PatchStream`. Before the first output of a batch, it adds the
blank line that one process writes, when an earlier batch showed a commit.
A batch that shows no commit writes nothing, as one process would. So the
parser reads the same bytes as from one process, and the per-commit limits,
fragments, their order and every parse error are the same.

The end of each batch is handled like the end of one process: the final
record of the batch waits until its Git process exits successfully. When a
batch fails, the scan stops with the `GitExit` error before that record, and
the later batches are stopped. The message holds the standard error of the
failed process only. The `GitStderr` issue is emitted once, before the final
record of the history, when any batch wrote a line that is not ignored.

Bounds:

- At most `history_processes` Git processes run, and at most two batches for
  each process are queued.
- `ReorderBuffer` bounds output that waits for the parser: 4 MiB for the
  batch that the parser reads and 128 MiB for later batches together. A
  thread whose output does not fit waits with the Git pipe full, so Git
  waits too. The batch that the parser reads never waits for a later batch,
  so the parser always makes progress. Parsed pieces return to a pool.
- Listed batches that no process has taken yet keep one line of 41 or 65
  bytes for each commit, up to 10,000,000 commits. A longer list uses one
  process.
- Events kept until the list succeeds hold about 32 MiB of fragment bytes
  (`HELD_EVENT_BYTES`), plus the fragments of the one file record whose
  parse passes that size. A history that reads archives waits for the list
  before it starts batches, because the members of one archive can add up
  to far more.
- `git_stderr_bytes` is one `OutputBudget` that all batch processes share.
  A warning that each process repeats counts once for each process.
- Cancellation, a stop from the consumer and an error end the visit: every
  Git child is killed and reaped, and every thread is joined before `visit`
  returns. A child that cannot be stopped or reaped fails the scan, as with
  one process.

`tests/git_history.rs` compares the events and errors of one process with
several splits on synthetic histories, and the `rustleaks` CLI tests compare
reports for several `--jobs` values.

## File fragments

Without `FileOptions::complete`, `FileSource` splits a file, standard input
or an archive member into fragments. The CLI uses the default options: a
chunk size of 100,000 bytes (`DEFAULT_CHUNK_SIZE`) and a read-ahead of 25,000
bytes (`MAX_BOUNDARY_READ_AHEAD`). Where a fragment ends depends only on the
bytes of the input:

1. A fragment starts where the fragment before it ended, or earlier to
   repeat its end (see below), and takes the chunk size. It ends there when
   the input ends within these bytes, or when they end with a blank line.
2. Otherwise it takes up to the read-ahead more bytes. It ends after the
   first blank line that the search finds, or at the end of the input.
3. A fragment that holds the chunk size plus the read-ahead without such a
   blank line ends after its last line feed. The bytes after that line feed
   start the next fragment.
4. A fragment without a line feed is emitted whole. So a line is cut only
   when it is longer than the chunk size plus the read-ahead.

A blank line is two line feeds with only spaces, tabs and carriage returns
between them. The two rules look for it in different ways:

- Rule 1 (`suffix_is_safe`) takes the spaces, tabs, carriage returns and
  line feeds at the end of the chunk-size bytes. They end with a blank line
  when they hold two line feeds. Spaces, tabs and carriage returns can
  follow the second line feed, so the next fragment can start inside a
  line, after only such bytes.
- Rule 2 (`scan_boundary`) starts at the last byte of the chunk size and
  counts line feeds. Any byte other than a space, a tab or a carriage return
  sets the count back to 0. The fragment ends after the second line feed.
  The search finds each line feed with `memchr` and looks only at the bytes
  right after it, so long lines cost little to search.
  So the first line feed of the blank line is the last byte of the chunk
  size or a later byte. A blank line that starts before that byte and ends
  after the chunk size does not end the fragment. Two examples are `\n \n`
  with the space as the last byte of the chunk size, and `\r\n\r\n` with its
  second carriage return as that byte.

A carriage return alone is not a line break. A fragment that ends after a
line feed keeps the carriage return before it. The cut of a line that is
longer than a fragment can fall between a carriage return and its line
feed.

Each fragment after the first repeats the end of the one before it
(`FileOptions::part_overlap`, default `DEFAULT_PART_OVERLAP`, 8,192 bytes,
at most half the chunk size). `repeat_start` starts the repeat after the
first line feed in the last 8,192 bytes. When they hold none, it starts at
a multiple of 4 characters into the Base64 run there (`run_phase_at`, with
the phase of the fragment's own start kept in `ChunkReader::run_phase`), so
that both fragments decode the run alike. A fragment that ends with a line
longer than that repeats nothing, and neither does a repeat of only
whitespace or the last fragment of an input. Bytes that a fragment
repeated (`ChunkReader::carried`) are never repeated again, so a fragment
that ends inside them cannot make the next one repeat them once more, and
each byte is scanned at most twice. The earlier fragment records the
repeated length in `Fragment::continued_bytes`, and the engine drops a
candidate whose start in the original bytes is in that tail
(`adjusted_start`). A required rule's candidates are never dropped. A
finding of a rule with `[[rules.required]]` is dropped only when it and all
its required findings start in the repeated bytes (`in_continued_bytes`: by
exact range, or by line when the repeat starts a line). The later fragment
cannot see a required value before the repeat. So a finding with required
values on both sides of the repeat start can be reported by both
fragments. So can a decoded composite finding near a repeat that starts
inside a line, since it has no exact range to place it. `SourceRunStatistics::scanned_bytes` and the
source byte budget count repeated bytes once. A decoded finding maps to its whole encoded text, which
can start before the tail and end in it, so its start is estimated in
proportion to its place in the decoded text (`estimated_original_start`). So the later fragment, which sees what follows, reports it, and no
finding is reported twice. The cut point is the start of the repeat, so a
secret is lost only when it is longer than the repeat and a fragment ends
inside it. The repeated bytes count toward the chunk size of the later
fragment, so the buffer and the longest fragment do not grow.

How the source reads:

- It calls the reader again after a short read, until the fragment has the
  bytes that it needs. So a pipe that delivers a few bytes at a time gives
  the same fragments as a file.
- One buffer holds the fragment that is being read. Bytes that were read
  after the end of a fragment move to the front of the buffer and count
  toward the chunk size of the next fragment. So no fragment is longer than
  the chunk size plus the read-ahead, and no byte is dropped. Only the
  repeated bytes are in two fragments. A stopped visit keeps these bytes
  for the next visit.
- The buffer has the chunk size. It grows once, to the chunk size plus the
  read-ahead, when a fragment first reads ahead. A directory walk keeps one
  buffer for each reader thread.
- The start line of a fragment is 1 plus the line feeds before its first
  byte.
- Only the first fragment of an input is checked for a binary format: its
  first bytes, up to the chunk size. A match skips the input. Later
  fragments are scanned whatever they start with.
- Cancellation is checked before each read and before each fragment.

A read error, or a read that returns no bytes before the end of the input,
ends the input:

- A fragment that still needs bytes is not emitted. An empty fragment at
  line 0 carries a `BoundaryRead` issue.
- Before the first byte of a fragment, a read error gives an empty fragment
  at line 0 with a `Read` issue, and a read without bytes ends the file
  without an event.
- Bytes before a full chunk that end with a blank line need no more bytes.
  They are emitted, with the `Read` issue when a read error ended the input.
- `SourceRunner` does not scan a fragment that comes with an issue.

A cut can still hide a match that is longer than the repeat. A complete
target has no cuts.

`tests/chunk_boundaries.rs` checks the fragments and the findings near their
ends. The unit tests in `src/file.rs` compare scripted readers with a model
of these rules that works on the whole input.

## Directory reader threads

`DirectoryOptions::read_threads` sets how many threads open and read the
files of a directory walk. The default, 1, reads every file on the calling
thread. The `rustleaks` command uses one reader for each detection thread, up
to 2 (`MAX_READ_THREADS` in `crates/rustleaks-cli/src/run.rs`, whose doc
comment gives the reason).

With more than one reader:

- The calling thread walks the tree in the same order as with one reader
  and makes every decision before a file is opened: metadata, path allowlists, the
  `.git` metadata selection, complete-mode exclusions, the size limit and
  symbolic links. Only opening a file, reading it and splitting it into
  fragments move to a reader thread, which runs the same code as one thread.
- Walk results wait in one queue in walk order: issues, files and archives.
  Only the calling thread calls the callback, and only with events from the
  head of the queue. So events, issues, errors and their order do not depend
  on the reader count. The first stop or error in walk order ends the walk,
  as it does with one reader.
- Archives and compressed streams are read on the calling thread when they
  reach the head of the queue, so a scan reads one archive at a time.
- The queue holds at most 8 entries for each reader. Each file in it holds at
  most one finished event, and its reader waits before it hands over the
  next. Each reader keeps its own read buffer, of the chunk size plus the
  read-ahead at most. For R readers, this stage holds at most 9R fragments
  and R read buffers. In complete mode, a fragment is a whole target, up to
  the complete-target limit.
- The calling thread checks cancellation before it forwards each queued
  event, so no event reaches the callback after cancellation is seen.
  Readers check the caller's cancellation and the end of the walk at the
  same points as a file source. A reader blocked in a read call finishes
  that call first.
- A reader starts when the walk finds a file and no started reader is free,
  up to the limit. If a thread cannot start, the started readers read the
  files, or the calling thread reads them when none started. If a reader
  panics, the walk ends with a terminal source error, and the panic is raised
  again when the threads are joined.
- `tests/directory_readers.rs` compares events, findings, issues and their
  order for 1 to 8 readers on mixed trees, with a stop or an error at every
  event, with cancellation, and in complete mode. The `jobs` tests in the CLI
  suite compare reports and logs across `--jobs` values.

## Complete targets

`FileOptions::complete(maximum)` reads one eligible target to a clean end of
file before it is scanned. The CLI uses this for `--complete-profile`.

### Reads

- Each read asks for at most the remaining allowance plus one byte. Input
  exactly at the limit is accepted after end of file; seeing one more byte
  fails the target. File metadata is not the only size check.
- Data with end of file completes the target. Data with an error other than
  end of file fails it, and none of its bytes are published. A reader that
  returns zero bytes with `ReadStatus::Continue` fails as no progress; there
  is no retry. A reader that reports too many bytes also fails.
- A complete `FileSource` allows one visit. It cannot publish the rest of a
  failed attempt later.
- MIME selection looks at the first `min(length, 100000)` bytes after the
  full read. The size limit comes first, so an oversized binary file fails
  the limit instead of being skipped as binary.

### Exclusions and failures

- Intentional exclusions stay exclusions: path allowlists, directory size
  limits, symbolic links that are not followed, directory link targets, empty
  files, binary MIME types and archive depth. `SourceIssueDisposition`
  separates `Excluded` from `CoverageFailure`.
- Complete directory traversal applies a known path exclusion before it reads
  metadata, follows links or opens the file. An excluded dangling link does
  not stop later files. In normal (not complete) mode, traversal keeps its
  usual order.
- Complete TAR and ZIP traversal can skip an excluded member before copying
  or decoding it. Container, entry-count, spool, TAR header and padding, and
  ZIP header and range checks still apply. A bad CRC in an excluded ZIP member
  need not be checked. Formats with shared blocks still decode what later
  eligible members need. Path pruning still covers only first-level members.
- Directory, archive spool, member, decode, corruption and resource failures
  are terminal `SourceError` results. A failed target is never scanned.
  Earlier completed targets can stay in the result.
- `SourceRunner::fail_on_coverage_error(true)` turns a coverage-failure issue
  from any source into an incomplete result, before its fragment is scheduled.
- Runner terminations are `SourceError`, `BudgetExceeded`, `Cancelled`,
  `WorkerPanic` and `Stopped`. Only `Completed` means complete coverage.

### Archives

- A final `.tgz` suffix, in any ASCII case, is read as gzip-compressed TAR
  in normal and complete scans. It uses one archive depth level, like
  `.tar.gz`.
- ZIP prefix discovery walks central-directory entries within the remaining
  entry limit, with one extra check for another entry. It validates each
  smaller local-header offset, including directories, and stops at offset
  zero. The minimum offset, or the central-directory offset for an empty
  ZIP, bounds a prefix scanned before the members under the ZIP's own path.
  Prefix bytes use ordinary file scanning and do not count as expansion.
  Only member traversal charges the entry count. If discovery fails, member
  traversal continues with its normal issues. A discovery error is reported
  after the members unless traversal already reported the same issue, even
  if a later read succeeds.
- A RAR prefix, `RarStart::prefix`, is scanned before the members in the
  same way. After the members, the bytes from the ZIP comment
  (`rawzip`'s comment offset) or from the end of the RAR end-of-archive
  block (`rar::RarEnd::Block`) to the end of the input are scanned under
  the archive's own path, through `outside_members`. Their fragments start
  at the line after the line feeds before them: a ZIP rereads the input up
  to the comment to count them, only when a comment or trailing data
  exists, and RAR extraction counts them as it reads. rawzip finds the ZIP
  end record only within about 64 KiB of the end, so a ZIP with more
  trailing data than that does not open and is a plain file.
- With a depth limit above 0, a ZIP or RAR name whose first 512 bytes do
  not start with its signature is searched for one (`Reading::Search`). A
  RAR input shorter than that with no signature is a plain file. So a RAR
  signature after a short program is read like one after a long program,
  and like a ZIP after a program. At the depth limit, a searched file is
  opened as below the limit: `rawzip` must find a ZIP end record, or
  `rar::read_start` a RAR signature. A file that opens is then read as a
  plain file, as `Reading::Plain` reads it at depth 0. Then it gives the
  `Excluded` depth issue when limit issues are on, unless the scan stopped.
  Prefix discovery and member traversal do not run. A ZIP stream is still
  spooled first, so the spool limit applies. A file that does not open is a
  plain file without the issue, at every depth. A ZIP or RAR that starts
  with its signature is skipped at the limit before it is read.
- In complete mode, a searched file at the depth limit that is over the
  complete target limit gives only the depth issue, so the depth limit
  stays an exclusion and the scan goes on. A file in memory is checked by
  its length. A file or stream is counted as it is read: a complete target
  publishes nothing before its last byte, so a plain read that fails after
  more bytes than the limit published nothing.
- Strict 7z member lengths:
  - In complete mode, lengths are always strict, even if
    `ArchiveOptions::strict_7z_member_lengths(false)` was set. A short member
    fails. Earlier members are already published.
  - In normal mode, the default is `false`, which accepts a member that ends
    before its declared length. A caller can turn the check on with
    `strict_7z_member_lengths(true)`. A length mismatch then gives a
    recoverable decode issue at the end of the short member and stops that
    archive. Earlier members and the bytes of the short member are already
    published.
  - Strict lengths add no authenticity or CRC check.
- Members stream. The file scanner reads until a fragment has its bytes, so
  fragment boundaries do not depend on how a decoder splits its output; see
  [File fragments](#file-fragments). Each plain member reaches the scanner
  through a reader that fills every read unless the member ends. A 7z member
  keeps its decoder's chunk-sized reads: the reader keeps one chunk at a
  time. `tests/archive_streaming.rs` compares the fragments of every member
  with the fragments that a `FileSource` gives for the member's bytes. For
  7z it also replays the read sizes of the decoder, which gives the same
  fragments as one read of the whole member.
- A read failure inside a member ends that member. A normal scan keeps the
  bytes before the failure and then gets the archive issue; a complete scan
  sees a read error, publishes nothing for that member, and fails with the
  archive issue. A TAR container stops after a failed member; ZIP continues
  with the next member. After a compressed TAR ends, or a compressed member
  is skipped as binary, the rest of the stream is decoded so trailers and
  checksums are still checked.
- 7z coder graphs reject duplicate bindings, invalid packed inputs and cycles
  before any decoder is built. This check is linear in the stream and coder
  counts.
- Compressed RAR3 and RAR5 decoding and all 7z decoding rely on catching
  panics on malformed input. When the final binary uses `panic=abort`, those
  paths are rejected as unsupported-archive issues before the decoder runs.
  Stored RAR members and the other decoders still work.

### Coordinates and Git

- For a complete file or archive member, raw byte ranges refer to the
  target's original bytes from offset zero. Findings on the same line stay
  separate; fingerprints are not a deduplication key. Decoded findings keep
  their encoded-segment location, and their raw range is
  `FindingRange::Unavailable`.
- Git text targets are still the added lines of each hunk. Context and
  deleted lines are not scanned, and separate hunks are not joined. Raw
  ranges refer to the hunk buffer. Archive blobs from Git use complete reads
  only when the archive file options select it.
- `ScanOptions::max_target_bytes` skips a target. It is not a complete-mode
  limit and does not make a result incomplete.

### CLI profile

- Known configuration and baseline files are excluded before any read, using
  the same normalized `FilePath` values as the CLI's normal filter. Symbolic
  link aliases are not resolved. Archive members use exact decorated paths;
  excluding a container path does not exclude its members. Directory mapping
  uses the emitted spelling, including `./`.
- Skipped control files use no admitted source bytes in complete mode.
- Standard input keeps its plain text domain. Archive depth does not add a
  file name or detect archives by content.
- Archive limits apply to each archive traversal and are separate from target
  and operation admission. Link limits count exact link bytes. Each link is
  checked against its own limit and the operation limit before it is built.
  An unknown or disabled platform, a missing remote and an empty commit mean
  that no link applies. A discovery, build or admission failure makes the
  result incomplete.

## Example profile on large inputs

These scans show what the [example
profile](../user/complete-scanning.md#the-profile-file) does with some large
inputs. They are not a promise about other inputs, rules or releases. The
user guide keeps only the advice that follows from them.

How the scans were run:

- An optimized build (`bazelisk build -c opt //crates/rustleaks-cli:rustleaks`).
- Every built-in rule, which is the default, as the rule files were on
  2026-11-16.
- `--complete-profile` with the example profile, `--max-decode-depth 5`,
  `--max-archive-depth 0` and `--base64-mode compatible`.
- Synthetic inputs with known GitHub tokens. Each row is one scan of one file,
  or of one folder where the row says so.

| Input | Size | Result | Limit that stopped the scan |
| --- | --- | --- | --- |
| A folder of 132 files with plain tokens, or of 186 files with Base64 tokens. Each file has one token, or one almost valid token, across byte 4,096. | 4,160 to 4,216 bytes per file | Complete. Every planted token was found once, on the right line. | None |
| The same, with the token across byte 65,536, 100,000, 125,000, 153,672 or 182,344 | 65,600 to 182,464 bytes per file | Stopped. Each scan reported 7 to 16 of its 50 or 72 planted tokens. | `operation_work_units`, the limit for the whole scan |
| One 64-byte JSON record per line. A token on every line, on every other line, or on no line. | 512 KiB and 2 MiB | Stopped. No planted token was reported. | `fragment_work_units`, the limit for one file |
| The same records on one long line, with tokens | 512 KiB and 2 MiB | Stopped. No planted token was reported. | `fragment_finding_payload_bytes`, because each finding keeps a copy of the whole line |
| The same records on one long line, without valid tokens | 512 KiB and 2 MiB | Stopped | `fragment_work_units` |
| One Base64 value that holds 4,096 records, encoded once or twice | 289,467 and 385,951 bytes | Stopped. No planted token was reported. | `fragment_work_units` |
| 20,000 lines, each the Base64 form of one token | 1,140,021 bytes | Stopped. No planted token was reported. | `fragment_work_units` |

The last row comes from a separate scan with the same options. A second run
of that input with a much larger profile completed. It needed about 71
million work units in one file with `--base64-mode compatible`, and about 95
million with `--base64-mode extended`. The example profile allows 10 million
for one file. With only the Gitleaks-based rules (`--config
crates/rustleaks-core/default/gitleaks.toml`), the same input completed under
the example profile in both modes and needed less than 250,000 work units.

## What these limits do not bound

- Directory enumeration, configuration loading, compiled rule storage,
  allocator capacity and regex caches.
- Session decoration, redaction, fingerprints and report conversion.
- The total size of ignore-file input. One ignore-file token is limited to
  64 KiB; the caller limits the total.
- Elapsed time. Use cancellation for a time limit.

An 8 MiB source limit is not an 8 MiB memory limit. Record an exhausted
budget as incomplete coverage, not as a fast clean scan.
