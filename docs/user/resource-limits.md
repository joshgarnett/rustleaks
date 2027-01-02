# Resource limits

This guide is for people who scan large or untrusted input with the
`rustleaks` command or the `rustleaks-core` library. It lists the built-in
limits, the options that change them, and what happens when a scan reaches
one.

## The most important rule

A scan that reaches a limit has not checked all of its input. Treat it as
incomplete coverage, not as a clean result. Depending on the limit, Rustleaks
skips one input with a warning, or stops and exits with code 1. A scan
with `--complete-profile` fails on coverage gaps within its selected input
scope. See [What a complete scan does not
cover](complete-scanning.md#what-a-complete-scan-does-not-cover).

## Limits in normal CLI scans

| What | Default | Flag | Profile key (complete scans only) | When reached |
| --- | --- | --- | --- | --- |
| Decode depth | 5 levels | `--max-decode-depth N`; `0` turns decoding off | - | Deeper encoded text is not decoded. |
| Archive depth | 0, archives are not opened | `--max-archive-depth N` | - | Deeper archives are not opened. |
| Entries in one archive | 1,000,000 | - | `archive_entries` | Warning; the rest of the archive, or for 7z the whole archive, is skipped. |
| One archive member, decompressed | 4 GiB | - | `archive_member_bytes` | Warning. See [Archives](#archives). |
| One archive, decompressed in total | 16 GiB | - | `archive_total_bytes` | Warning; the rest of the archive is skipped. |
| Temporary storage for one archive | 1 GiB | - | `archive_spool_bytes` | Warning; the ZIP, 7z, Zstandard or LZ4 archive that needs it is skipped. |
| Archive parts kept in memory | 64 MiB, or the member limit if it is lower | Fixed | Fixed | Warning; the member or archive is skipped. See [Archives](#archives). |
| PPMd model size that a RAR3 member sets | 64 MiB | Fixed | Fixed | Warning; the member and the rest of the RAR archive are skipped. See [Archives](#archives). |
| File size | No limit | `--max-target-megabytes N` (N times 1,000,000 bytes) | - | Warning; the file is skipped. |
| Size of one scanned piece of a file | About 100,000 bytes, at most 125,000 | - | `target_bytes`, which makes each file one piece | Larger files are scanned in several pieces. See [Parts of a file](#parts-of-a-file). |
| Symbolic link hops | 64 | Fixed | Fixed | Warning; the link is skipped. |
| `git log` or `git diff` output for one commit | 1 GiB and 16,000,000 lines | - | `git_patch_bytes` and `git_patch_lines` | The scan stops with exit code 1. |
| Git error output kept | 1 MiB, for all `git log` processes of a scan together | - | `git_stderr_bytes` | The scan stops with exit code 1. |
| One archive file read from Git | 1 GiB, and at most the archive temporary storage | - | `git_blob_bytes` and `archive_spool_bytes` | Warning; the archive is skipped. |
| Metadata of one commit | 16 MiB | - | `git_metadata_bytes` | The scan stops with exit code 1. |
| One path in Git output | 1 MiB | - | `git_path_bytes` | The scan stops with exit code 1. |
| Changed files and diff hunks in one commit | 1,000,000 files, 2,000,000 hunks | - | `git_files` and `git_hunks` | The scan stops with exit code 1. |
| Distinct commits counted | 100,000,000 | Fixed | Fixed | The scan stops with exit code 1. |
| Source warnings and errors kept, such as unreadable or skipped files | 10,000 | - | `operation_issues` | Later ones are counted, not kept, and one log line gives their number. The scan goes on, and the exit code and report do not change. |
| Time | No limit | `--timeout N` seconds | - | The scan stops with exit code 1 and reports what it found so far. A part of standard input that was still being read is not scanned. |
| Detection threads | One for each CPU that Rustleaks may use, up to 12 | `--jobs N` | `workers` | Not a coverage limit. Findings do not depend on it. See [Detection threads](#detection-threads). |
| `git log` processes that read history at the same time | One for each detection thread, up to 6 | `--jobs N` | `workers` | Not a coverage limit. Findings do not depend on it. See [Git history](#git-history). |

The profile keys belong to a `--complete-profile` file, so you can change
those limits only in a complete scan. A complete scan also limits detection
work and findings, with the profile keys that start with `fragment_` and
`operation_`; see [Scan budgets](#scan-budgets). Exceeding a coverage limit
within the selected input scope makes the scan incomplete, and it exits
with 2. Decode and archive depth set that scope; reaching them does not
make the scan incomplete. See [Complete
scanning](complete-scanning.md#what-a-complete-scan-does-not-cover).

Detection work grows with the input size, the number of rules and the decode
depth. Many encoded values in one piece of input, such as one Base64 value on
each line, need work in proportion to their number. Work counts can change
between releases, so measure them again before you reuse work limits.

`--timeout` is checked between steps. A single long step, such as one pattern
search over a large input, finishes before the scan stops. The timeout is not
a hard deadline. Rustleaks scans a [part](#parts-of-a-file) of standard
input only when the part is full or the input ends. So when a program
writes its output slowly and the timeout stops the scan, the report holds
nothing from the part that was still being read, up to 125,000 bytes.

### Parts of a file

Without `--complete-profile`, Rustleaks reads a file, an archive member or
standard input in parts and scans each part on its own. A smaller input is
one part. This also holds for an archive member in a `git` scan with
`--max-archive-depth` of 1 or more. The added lines of Git history are not
split in this way. A part ends by these rules:

- A part takes 100,000 bytes. It ends there when the input ends, or when
  these bytes end with a blank line. Spaces, tabs and carriage returns can
  follow that blank line.
- Otherwise the part takes up to 25,000 more bytes and ends after the first
  blank line that it finds from the last of the 100,000 bytes on.
- If it finds no blank line, the part ends after its last line feed. The
  rest of that line starts the next part.
- A part without a line feed is one long line. It is cut at 125,000 bytes.

A blank line is two line feeds with only spaces, tabs and carriage returns
between them. In the second rule, the first of the two line feeds must be
the last of the 100,000 bytes or a later byte. A blank line that starts
before that byte and ends after the 100,000 bytes does not end the part.
A carriage return alone is not a line break.

The parts depend only on the bytes of the input. A file, the same bytes on
standard input and the same bytes in an archive give the same parts, however
the bytes arrive.

Without the repeated bytes, a part starts at the start of a line, with two
exceptions:

- After a blank line that ends a part at 100,000 bytes, the next part can
  start after spaces, tabs or carriage returns of its first line.
- After the cut of a line longer than 125,000 bytes, the next part starts
  inside that line. The cut can fall between a carriage return and its line
  feed.

Each part after the first also repeats the end of the part before it. It
repeats the lines that start in the last 8 KiB (8,192 bytes) of that part.
When those bytes hold no line feed, such as in a line longer than 125,000
bytes, it repeats them. The repeat then starts a multiple of 4 characters
into any Base64 text there, so that the later part decodes it the same way.
The repeated bytes count toward the size of the later part, and bytes that
a part repeated are not repeated again. A finding that starts in them is
reported only by the later part, so each finding is reported once. A
finding of a rule with `[[rules.required]]` stays with the earlier part
when one of its required values is before the repeated bytes. So a secret
of at most 8,192 bytes is found when a part ends inside it, such as a
private key over several lines or a secret across the cut of a long line.
The repeat reads no byte twice from the input. It scans each byte at most
twice, and on most inputs about 8 percent more bytes.

A part that starts with repeated lines counts the columns of its first line
from the start of that line. So a finding gets the columns of a scan of the
whole file, with two exceptions. On that first line its columns are one
lower. After the cut of a long line they count from the start of the part.

These findings can still be missed:

- A secret longer than 8,192 bytes, when a part ends inside it.
- A secret that is on another line than the keyword of its rule, when the
  keyword is in another part. A rule with `keywords` scans a part only when
  the part holds one of them. For most rules the keyword is part of the
  secret or next to it. For a few, such as
  `rustleaks.ibm-cloud-user-api-key` and `sourcegraph-access-token`, one
  form of the secret holds no keyword.

A complete scan reads each file as one part and has no such places. See
[Complete scanning](complete-scanning.md).

### Git history

Rustleaks reads `git log` output while Git runs. It parses one changed file of
one commit at a time, so the memory for Git output follows the largest change,
not the length of the history. Detection threads can hold more diff hunks; see
[Detection threads](#detection-threads). The Git limits above apply to
each commit, from one `commit` line of the output to the next. No limit
applies to the total size of the history. A `git diff`, used by `--staged`
and `--pre-commit`, has no commits, so its whole output counts as one commit.

When Git fails, or a later commit reaches a limit or cannot be read, the scan
stops with exit code 1. The report can then hold findings from the commits
before that point.

#### Several Git processes

One `git log` process uses about one CPU, so it limits how fast a history
scan can be. With more than one detection thread, Rustleaks reads the
history with several `git log` processes at the same time: one for each
detection thread, up to 6. Each process reads a part of the history.
Findings, their order, reports, warnings and exit codes do not change.

Rustleaks uses one process with `--jobs 1` or the profile key `workers=1`,
and with `--log-opts`, `--staged` or `--pre-commit`, because those options
can change which commits Git shows. It also uses one process for a short
history and in a few other cases. When Git fails, the error text in the log
line comes from the process that failed.

Memory and error output:

- Each `git log` process maps the pack files of the repository and keeps its
  own caches. For large histories, one process can use from hundreds of
  megabytes to more than 2 GB. A process for one part of the history usually
  uses less than one process for the whole history. To use less memory, set
  a lower `--jobs` value.
- The error output of all `git log` processes counts toward
  `git_stderr_bytes` together. A warning that each process writes, such as
  the one about a too low `diff.renameLimit`, counts once for each process
  that writes it.

### Detection threads

Rustleaks scans with one detection thread for each CPU that it may use, up
to 12. On Linux, this number follows the CPU affinity and the cgroup CPU
quota of the process. If Rustleaks cannot find the number, it uses one
thread. `--jobs` can set more. See
[More threads are not always faster](#more-threads-are-not-always-faster).

`--jobs N` sets the number of threads. It has no fixed maximum. If the system
cannot start a thread, the scan stops before it reads any input and exits
with 1, or with 2 under `--complete-profile`. `--jobs` also replaces
`workers` in a `--complete-profile` file, so the order is `--jobs`, then the
profile, then the CPU count up to 12.

Findings, their order, reports, warnings and exit codes are the same for any
number of threads. A scan that stops early, because of `--timeout` or a
profile limit, can have different findings.

One thread reads the input and splits it into pieces. Each detection thread
scans one piece at a time. Without a profile, up to N pieces wait for a
thread, but never more than 1,024. With a profile, `queue_capacity` sets
this number. So memory grows with the thread count:

- At most 2 times N plus 1 pieces are in memory when the queue holds N. A
  piece of a file is at most 125,000 bytes. A piece of Git history is one
  diff hunk, which can be as large as one changed file.
- In a `dir` scan, the threads that read files hold a few more pieces. See
  [Reading files](#reading-files).
- Each detection thread keeps its own pattern search caches. All threads
  together keep about 128 MiB of them, and each thread keeps at least
  8 MiB, so the total grows past 128 MiB above 16 threads. A thread frees the
  caches it has not used recently when it reaches its share. These sizes are
  estimates, and they do not count the compiled patterns, which all threads
  share.

With `--complete-profile`, a piece of a file is the whole file, up to
`target_bytes`.

#### Reading files

In a `dir` scan with two or more detection threads, one thread walks the
folder and two other threads open and read the files. Findings, their order,
reports, warnings and exit codes are the same as with one thread. Archives,
and compressed files such as `app.log.gz`, are still read one at a time.
With `--jobs 1`, one thread walks the folder and reads every file.

#### More threads are not always faster

Past some number of threads, a scan gets no faster, but each added thread
still uses memory. The scan is then limited by something that more
detection threads do not speed up:

- For a folder, two threads read the files. When the detection threads scan
  pieces faster than these threads can open and read files, added threads
  wait. This happens first on folders with many small files, where opening
  each file takes most of the time.
- For Git history, `git log -p` produces the input. Up to 6 `git log`
  processes run at the same time, one for each detection thread. Past that,
  history scans are usually limited by Git, not by detection threads. See
  [Several Git processes](#several-git-processes).
- Input with many matches, such as files dense with keywords, keeps gaining
  from more threads for longer, because detection is most of the work.

To find the best value for your input, time a scan at a few `--jobs` values.
To use less memory, set a lower value.

### Archives

Rustleaks reads most archives as streams. It decompresses and scans each
member while it reads it, and splits a member into pieces in the same way as
a file. Some parts are kept in memory; see the list below.

ZIP and 7z archives need random access. An archive file found by `dir` is
read in place. Any other ZIP or 7z input, such as one inside another archive
or one read from Git, is first copied to temporary storage: in memory up to
1 MiB, and otherwise to a temporary file.
Zstandard and LZ4 streams that are not files on disk are copied in the same
way, because Rustleaks checks their frame structure before it decodes them.
A member named like a ZIP whose content does not start like one, such as a
text member, is copied too, also at the depth limit, so that Rustleaks can
look for a ZIP end record. Such a member over the temporary storage limit
gives a limit warning and is not scanned as a plain file.
TAR and the other compressed formats need no temporary storage.

ZIP and RAR scans also read the data outside the archive as a plain file.
That is the data before the first ZIP member header or before the RAR
signature, and the data after the end of the archive, with the ZIP comment. Their
bytes use ordinary file limits and the binary check, and do not count as
archive expansion. The rest of this paragraph is about the ZIP prefix.
For an empty ZIP, the prefix ends at the central directory.
Finding that boundary is subject to the remaining archive entry limit. If
the limit or damaged metadata prevents this, the prefix is not scanned;
member traversal still follows its normal limits and error handling.
Discovery failures give an archive issue even if a later read succeeds. The
prefix uses ordinary file limits and the binary check. Its bytes do not
count as ZIP expansion toward the member or total byte limits. For a ZIP
inside another archive, the outer member still counts in full.

At the depth limit, the members of a ZIP or RAR are not read. A ZIP or RAR
with other data before its signature, such as a script, is read whole as a
plain file instead, as with `--max-archive-depth 0`, and then gives the depth
warning. It uses ordinary file limits and the binary check. In a complete
scan, such a file larger than `target_bytes` is not scanned. It only gives the
depth warning, which does not make the scan incomplete.

Temporary files:

- are created in the system temporary folder, which `TMPDIR` sets on Unix
  and `TMP` or `TEMP` sets on Windows;
- have owner-only permissions on Unix and exclusive handles on Windows;
- are unlinked after opening on Unix and deleted on close on Windows. After
  those steps, closing handles or process exit reclaims the storage. A
  process killed before the Unix unlink can leave the named file behind; and
- count toward the temporary storage limit of one archive, together with the
  copies kept in memory. Nested copies count together. The copy of an
  archive file from Git is the exception; see **Git** below.

If the temporary folder is in memory, such as a `tmpfs` folder on Linux,
temporary files use memory.

The limits work as follows:

- **Entries.** Each TAR, ZIP and RAR entry counts when it is read. A 7z
  archive counts all its entries before it is read, so it is skipped as a
  whole when they do not fit.
- **One member.** A TAR, ZIP or 7z member whose stated size is above the
  limit is not read. For TAR and ZIP, the rest of the archive is skipped too;
  for 7z, the whole archive is skipped. A compressed file, such as
  `app.log.gz`, has no stated size. Rustleaks scans it up to the limit and
  then reports the warning.
- **Total.** Rustleaks counts the bytes of each member and the bytes that
  each decompression step produces. A member inside a compressed TAR, such as
  `release.tar.gz`, counts once for the TAR stream and once as a member. When
  the total is reached, the bytes before it are scanned and the rest of the
  archive is skipped.
- **Parts kept in memory.** Some parts cannot be streamed: a whole RAR member
  (packed and decoded), a whole Snappy or MinLZ stream, a TAR long name or
  PAX record, 7z headers, and the decoder dictionaries of 7z, Zstandard and
  LZIP. Each is limited to 64 MiB, or to the member limit if it is lower. A
  RAR member over the limit skips the rest of the RAR archive. A larger dictionary or 7z
  header skips the stream or archive.
- **RAR3 PPMd model.** A RAR3 member compressed with PPMd sets a model size
  of up to 256 MiB. Rustleaks reads models of up to 64 MiB. A larger model
  gives a warning, and Rustleaks skips that member and the rest of the RAR
  archive. One 64 MiB model can use up to about 2.1 GiB of memory. Nested
  RAR archives can hold one model for each level.
- **Git.** An archive file from Git history is copied to temporary storage
  before it is read. A file larger than `git_blob_bytes` or the temporary
  storage limit is skipped with a warning, and the history scan continues.
  This copy does not count toward the temporary storage limit of the
  archives inside it. So one archive from Git can use its own copy and that
  limit at the same time: up to 2 GiB with the defaults.

Because members are scanned while they are read, a damaged or too large
archive can be reported after some of its members, or part of one member,
were scanned. A member whose CRC check fails at its end is already scanned
when the warning appears. In a complete scan, a member is published only
after it has been read without a failure, but members before the failure
stay in the report, and the scan is incomplete.

The defaults are high because they mostly bound work and disk use, not memory.
The member and total limits bound the work that one archive, such as a
decompression bomb, can cause. The temporary storage limit bounds the disk
space of nested ZIP and 7z archives and of archives from Git. A scan reads one
archive at a time, also a Git history scan with several Git processes,
because one thread reads their output in order and opens each archive file.

### Limits on input you give Rustleaks

| What | Limit |
| --- | --- |
| Command-line arguments | 4,096 |
| One command-line value or path | 1 MiB |
| Path components when Rustleaks cleans a path | 4,096 |
| `--enable-rule` IDs | 4,096. The selected rules and the rules they require can hold at most 8 MiB of rule source text. |
| `extend` levels in a configuration | 2 |
| One configuration file, including `.gitleaks.toml` or `.rustleaks.toml` in the scanned folder and each `[extend]` file | 16 MiB. A larger file fails to load. Rustleaks reads at most one extra byte to detect an oversized input. |
| `--baseline-path` file | 256 MiB. Rustleaks reads at most one byte beyond the limit to detect an oversized input. It logs an error and scans without the baseline, as for a baseline it cannot read. See [Baselines](configuration.md#baselines). |
| One regular expression | 1 MiB of source, 4,096 levels of nesting, and 256 MiB for each compiled form. A repeat count can be at most 1,000, and the counts of nested repeats multiplied together can be at most 1,000. |
| One line of an ignore file | Less than 64 KiB, not counting the line feed. A line of 64 KiB or more stops parsing of that file, and the entries before it are kept. Rustleaks reads an ignore file one line at a time, so it never holds more than one line of the file in memory, plus the entries it keeps. |
| Report template | 1 MiB of source, 1,000,000 actions plus 1,000 actions for each finding, 128 levels of nesting. The report size has no limit, because Rustleaks writes the report while it renders. |
| Complete-scan profile file | 16 KiB |

A configuration or rule file that exceeds these limits fails to load.

## Large inputs under the example profile

Some inputs need much more work or finding memory than their size suggests.
Under the [example profile](complete-scanning.md#the-profile-file), they can
stop a complete scan:

- Many encoded values, such as one Base64 value on each line, can reach
  `fragment_work_units` or `operation_work_units`.
- Many findings on one long line can reach `fragment_finding_payload_bytes`,
  because the budget counts the full line length for each finding, even
  when findings share the stored line bytes.

A scan that stops at a limit is incomplete. It exits with 2, and its report
can miss secrets. It is not a pass. If this happens, raise the limit that the
status line names, run the scan again, and check that the status line says
`status=complete`. See [Complete scanning](complete-scanning.md#the-status-line).

## Memory

Rustleaks does not set a limit on total process memory, and the limits above
are not memory limits. Some cases use much more memory than the input size:

- Findings keep matches and secrets. With a `template` report they also
  keep their source lines, which the template `Line` field reads. A finding
  on a long line, such as minified code, then holds up to a whole piece of
  the input. The engine can share long source lines between findings. Other
  reports keep no lines. The finding payload budget counts the full field
  lengths for each record, lines included, whatever the report. That budget
  measures logical payload, not allocated memory.
- Some association rules in the Rustleaks provider rule file, such as
  `rustleaks.association.ramp-client-secret`, attach every helper in a
  piece of the input to every finding of the rule in that piece. Rustleaks
  stores that list once, and the `--complete-profile` limits count it once.
  Verbose output (`--verbose`) prints one `Required` line for each helper of
  each finding, so its size grows with findings times helpers. No limit
  bounds it, also with `--complete-profile`.
- Archives use read buffers for each archive level, plus the parts kept in
  memory that [Archives](#archives) lists. The XZ decoder sizes its
  dictionary from the stream header, without a Rustleaks limit. A complete
  scan holds each member in memory, up to `target_bytes`.
- Each detection thread holds its own piece of input and search caches. See
  [Detection threads](#detection-threads).
- Rustleaks may stop the process if memory runs out.

For untrusted input, run Rustleaks with an operating system memory limit, or
use `--complete-profile` to limit finding records and finding bytes.

## Limits for library users

The `rustleaks-core` engine sets no limits by default. Your program sets
them with the [scan budgets](#scan-budgets) below. See [Budgets and
cancellation](library.md#budgets-and-cancellation) for the Rust API and for
what your program must do.

The Rust option `ScanOptions::max_target_bytes` is a size limit, not a
budget. A content rule does not search a fragment, or a decoded pass of it,
that is longer than the limit. Rules that match only a path still run. The
outcome is still complete, and `ScanOutcome::content_skipped()` returns
`true` when a content rule skipped bytes this way. Check it, as well as
`is_complete()`, before you treat a result as clean.

The Go, Python and Node.js packages set an input size limit, a finding
record limit and a path length limit by default. They never set
`max_target_bytes`, so their content rules search the whole input. An
input over their size limit is not scanned: the scan fails with an
input-too-large error. With that limit off, an input of any size is
scanned. See Options and defaults
for [Go](../../bindings/go/README.md#options-and-defaults),
[Python](../../bindings/python/README.md#options-and-defaults) and
[Node.js](../../bindings/node/README.md#options-and-defaults).

In the packages, each finding also holds its fingerprint, which has its
own copy of the path. The finding payload budget does not count it. With
the path limit of 32,768 bytes and the default of 100,000 finding records,
the fingerprints of one scan can take about 3.3 GB, in the library and
again in the package. With long paths, lower the finding record budget. In
Node.js the fingerprints are part of the result buffer, so a scan with long
paths reaches `maxResultBytes` with fewer findings.

### Scan budgets

A scan budget limits one kind of work in one scan. The Rust library and the
Go, Python and Node.js packages have the same six budgets:

| Budget | Rust (`ScanBudget`) | Go (`BudgetKind`) | Python (`Budget`) | Node.js (`budget`) |
| --- | --- | --- | --- | --- |
| Decoded bytes | `max_decoded_bytes` | `BudgetDecodedBytes` | `decoded_bytes` | `decodedBytes` |
| Work units | `max_work_units` | `BudgetWorkUnits` | `work_units` | `workUnits` |
| Finding records | `max_finding_records` | `BudgetFindingRecords` | `finding_records` | `findingRecords` |
| Finding payload bytes | `max_finding_payload_bytes` | `BudgetFindingPayloadBytes` | `finding_payload_bytes` | `findingPayloadBytes` |
| Collected spans | `max_collected_spans` | `BudgetCollectedSpans` | `collected_spans` | `collectedSpans` |
| Normalization bytes | `max_normalization_bytes` | `BudgetNormalizationBytes` | `normalization_bytes` | `normalizationBytes` |

What each budget counts:

- **Decoded bytes.** The bytes that decoding produces. Each decoded pass
  counts in full before it is scanned: the input with its encoded values
  replaced by the decoded bytes.
- **Work units.** An internal count of detection steps. A work unit has no
  fixed time cost, and the count for the same input can change between
  releases.
- **Finding records.** Finding records, including the helper findings of
  rules with `[[rules.required]]` and records that a later step drops. So a
  scan can stop at this limit with fewer findings than the limit.
- **Finding payload bytes.** The total length of the text fields of every
  finding record: the rule ID, description, tags, paths, commit details,
  line, match and secret. A line that several findings share counts once
  for each of them. It is not a memory limit.
- **Collected spans.** Candidate matches that rules and decoding collect.
  Any limit here, even a large one, turns off the literal-anchored search
  that the engine uses for some rules, so those rules search more of the
  input and scans can take longer.
- **Normalization bytes.** The bytes that the engine copies, and the offset
  table that it builds, when it prepares input that is not valid UTF-8 for
  pattern matching. Valid UTF-8 counts 0.

Each limit includes its value. A budget applies to one scan of one input. If
you split one file or request into many scans, add your own limits for the
total bytes, findings, work and time.

When a budget runs out, the scan stops early and is not complete. The
result names the budget, its limit, the amount used and the amount that the
next step asked for. In Rust, a partial outcome keeps the findings of rules
that finished. The Go, Python and Node.js packages return no findings for a
scan that stops early. Every scan also reports what it used of each budget,
so you can choose limits from real inputs.

In the packages, a budget set on the engine applies to every scan. A budget
given to one scan replaces the engine's value of each budget that it sets.

In the `rustleaks` command, a `--complete-profile` file sets the same
budgets, with the `fragment_` keys for each piece and the `operation_` keys
for the whole scan. See [Profile keys](complete-scanning.md#profile-keys).
