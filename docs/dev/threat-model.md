# Threat model

This page is for maintainers and security reviewers. It lists what Rustleaks
treats as untrusted, the boundaries in the code, their controls, and the
limits that remain. Review it when a public input, feature, dependency, build
rule, workflow or release path changes.

## Assets and trust

These inputs are untrusted: scanned bytes, repositories, archives, paths,
configuration, regular expressions, templates, report fields, command-line
values and dependency updates.

A finding is sensitive. Its secret, match, line, metadata or required
findings may hold a live credential. Test data must be synthetic or a
reviewed upstream fixture.

The security goals are to:

- never miss a secret that Rustleaks found before without maintainer
  approval (see [Approval boundaries](../../AGENTS.md#approval-boundaries)),
  and record every finding change in the changelog;
- return a structured error or a bounded partial result for hostile input;
- keep first-party code free of unsafe Rust, except the reviewed C ABI and
  Node-API addon in `rustleaks-ffi` and the binding code that calls them;
- avoid hidden network or process-wide activity in the engine; and
- prevent accidental disclosure of finding values.

The local checks do not prove that every dependency is free of defects, or
that every target has runtime evidence. They keep a reviewed, locked boundary
and fail when that boundary changes.

## Boundary map

| Boundary | Code | Main controls | Tests |
| --- | --- | --- | --- |
| Engine and findings | `rustleaks-core/src/engine.rs`, `model.rs` | Byte input, checked locations, scan budgets, cooperative cancellation, `Debug` without content | Engine, model, controlled-scan, disclosure, property, detection corpus, `fragment_scan` fuzz |
| Configuration and rules | `rustleaks-core/src/config/`, `regex/` | Per-expression regex limits, extension depth 2, 4,096 selected rules, 8 MiB selected rule source, structured errors | Configuration, extension, regex corpus, property, `config` and `go_regex` fuzz |
| Rustleaks rule files | `rustleaks-core/src/native.rs`, `native/` | Only the built-in rule files, strict fields, no rule collisions | Rule file format, rule file and overlap tests |
| Decoders and locations | `rustleaks-core/src/decoder/`, `model.rs` | Caller decode depth, decoded bytes and work in budgets, checked offsets | Decoder, arbitrary bytes, locations, decoder corpus, `fragment_scan` fuzz |
| Files and directories | `rustleaks-sources/src/file.rs`, `directory.rs`, `path.rs`, `runner.rs`, `runner/budget.rs` | Bounded chunks and queue, optional complete targets, symlink hop limit 64, path normalization, optional budgets, workers joined | File, directory, path, symlink escape, chunking, complete-target, cancellation, budget and panic cleanup tests |
| Archives | `rustleaks-sources/src/archive.rs`, `archive/`, codec forks, selected decoders | Streamed members, no member extraction to disk, no link following, checked coder graphs, depth 8, 1,000,000 entries, 4 GiB member, 16 GiB total, 1 GiB spool, 64 MiB parts in memory, temporary spools unlinked on Unix or held exclusively on Windows | Format fixtures, traversal, link, bomb, nesting, streaming equivalence and spool cleanup tests, panic policy example, `archive` fuzz |
| Git and links | `rustleaks-sources/src/git.rs`, `git/`, `scm.rs` | No shell, commit names checked before `--stdin`, no network commands, repository textconv, external diff, fsmonitor and signature programs turned off, streamed output with limits for each commit, child killed and reaped | Hostile revision and path tests, command vector properties, temporary repositories, Git corpus, `git_patch` fuzz |
| Reports and CLI | `rustleaks-report/src/`, `rustleaks-cli/src/args.rs`, `config.rs`, `output.rs`, `report_file.rs`, `run.rs` | JSON and XML escaping, bounded templates, `--redact` before output, escaped terminal control characters, counts instead of values in diagnostics, new report files with mode `0600` on Unix, no symbolic link followed at the report path, a folder at the report path fails before the scan, 256 MiB baseline file | Report and CLI corpora, invalid byte, terminal control and redaction tests, report file and baseline limit tests, template properties and fuzz |
| C ABI and bindings | `rustleaks-ffi/src/` except `src/node/`, `rustleaks-ffi/include/rustleaks.h`, and the Go `unsafe`, cgo and `syscall` code and Python ctypes code under `bindings/` | Exact ABI number check, null and alignment checks, null accepted only with length 0, inputs copied before a call returns, out parameters cleared first, `catch_unwind` on every export, scratch dropped after a panic, the default input, finding record and path limits and the scan threads of [C ABI threads and limits](engine-internals.md#c-abi-threads-and-limits), no file access so `[extend] path` fails | FFI unit tests, header test, binding contract cases, selected Miri cases, 128 KiB caller stack test, `exports` fuzz |
| Node addon and package | `rustleaks-ffi/src/node/`, `rustleaks-ffi/node_api.bzl`, and the TypeScript code under `bindings/node/src/` | Options checked in TypeScript, inputs copied at the boundary, type-tagged handles, no Node call on pool threads, `catch_unwind` in every callback, bounded input, result and queue, finding values kept out of inspection and serialization. See [Node addon and package](#node-addon-and-package) | Packer and option unit tests, the packer tests under Miri, `node_options` and `node_pack` fuzz, addon tests with a panic hook, the Node-API signature test, the Node package tests on Node 24 and 26 with the binding contract cases and the reference test, lifetime, cancel, queue and exit tests |
| Dependencies | `Cargo.lock`, `deny.toml`, `supply-chain/`, `supply-chain-exceptions.toml` | Locked versions and sources, cargo-vet audits, license, advisory, ban, build script, native code and unsafe policy | `just security`, cargo-deny, RustSec, cargo-vet, cargo-geiger, Miri |
| Bazel and local tools | `MODULE.bazel`, lockfiles, `BUILD.bazel`, `justfile`, `crates/xtask` | Pinned toolchains and lockfiles, declared inputs, exact tool versions, private bounded output, verified process cleanup | `just ci`, build system checks, package consumers, target compile matrix |
| Hosted CI | `.github/workflows/`, `.github/actions/setup/` | Read-only default permissions, minimal job grants, actions pinned by full SHA, no secrets in pull request and dry-run jobs | Pull request, nightly, weekly, CodeQL, native and dry-run workflows |
| Releases | Package metadata, release Bazel configs, `//release/linux-packages`, `release-dry-run.yml`, `publish.yml`, `release.yml`, `release` environment | Release checks on the exact `main` commit, repeat builds with byte comparison, Linux packages checked against the archive, checksums, SBOMs, signed provenance, protected publication | `just release-dry-run`, the hosted dry run, native smoke tests, package installs on glibc 2.28, attestation and bundle checks |
| Binding packages | `bindings.yml`, `publish-go.yml`, `publish-python.yml`, `publish-node.yml`, `release/go/`, `release/node/`, `release/python/upload.py`, `release` environment | Publish workflows that build nothing and publish the dry run's files, the `SHA256SUMS` attestation checked against `bindings.yml`, the candidate and `main`, release and tag checks repeated in each publish job after its approval, protected publish jobs, PyPI and npm trusted publishing with no stored token, an App token for `rustleaks-go` only, Go tags pushed in one atomic push, public bytes compared with the dry run's | The binding dry run, `upload_test`, `verify_public_test`, the workflow policy checks |
| Package managers | `packages.yml`, `joshgarnett/homebrew-tap`, `joshgarnett/scoop-bucket`, packaging GitHub App, `release` environment | Formula and manifest written from attested archives and checksums, release tag matched to the release commit, installs and channel versions checked before any push and without a credential, one-hour App token for contents write on the two repositories only, in a protected publish job that runs only Git, the GitHub CLI and the pinned token action, no version moves back and no stable channel moves to a pre-release | Workflow policy check, `release-artifact package-managers` and `check-upgrade` tests, Homebrew and Scoop install jobs |

Exact limits are in [Engine internals](engine-internals.md) and
[Resource limits](../user/resource-limits.md). Dependency reasoning is in
[Dependencies](dependencies.md). The
[regex backend review](../dependency-audits/regex-meta-backend.md) covers the
meta engine, its caches and the reverse NFA fallback.

## Known limits by boundary

### Engine and findings

- One regex search or transform cannot be interrupted.
- Many Rust allocations can abort when memory runs out.
- `Engine::scan_fragment` has no aggregate scan budget or cancellation;
  its `ScanOptions` still apply.
- Raw buffers are not zeroized. Removing detected secrets does not clean
  unrelated metadata.
- Budgets bound logical payload, spans and normalization, not process memory.
  Dense long lines can use the payload budget on a small input; callers must
  keep the incomplete status.

### Configuration and rules

- Regex limits apply per expression, not to the whole engine.
- Lazy DFA and fallback caches stay across scans and grow with concurrency or
  cloning.
- When the lazy DFA gives up, the search falls back to PikeVM. A fixed pattern
  stays linear, but hostile input or large Unicode classes can remove the
  speedup.
- The PikeVM estimate covers dependency search tables and stacks, but not
  allocator overhead.
- The caller owns reading configuration files. `FileSystemResolver` and the
  CLI read at most 16 MiB of each file. Other callers own the size of the
  text they pass.
- A configuration found in the scanned folder is input from that folder. It
  can turn off rules, allow findings, and read any file the user can read
  through `[extend]` or a symbolic link. The CLI shows only the kind and
  position of a parse or decode error, never the file text. For an error in
  a file read through `[extend]`, it also leaves out the unknown key, the
  allowlist pattern or the value that the error is about, and shows only
  the table or rule ID and the kind of problem. A warning for a setting
  that `[extend]` ignores names the rule ID, the setting and the path of the
  file, and no pattern or other value. Pass `--config` to keep a scanned
  folder from choosing its own configuration.
- A configuration from `RUSTLEAKS_CONFIG_TOML` or `GITLEAKS_CONFIG_TOML` is
  the user's own, like a `--config` file, and its errors are shown the same
  way.
- The `Display` text of a parse or decode `ConfigError` quotes the file, and
  the text of other errors can name its keys, rule IDs, patterns and values.
  Library callers that show it own that disclosure.
- Configuration is untrusted, so literal-anchor analysis is capped by choice
  and step counts, at most 256 literals of anchored searches join the
  keyword automaton, and the full keyword DFA is used only within the
  keyword size and depth limits.

### Rustleaks rule files

- Only the built-in rule files use the rule file fields. A configuration
  cannot use them, so a scanned folder cannot add a rule file.
- `buffer-v1` relations search each decoded segment as its own buffer, so one
  carrier cannot satisfy another's required predicate. Unfinished native
  rules publish no partial results.
- `bytes-v1` patterns compile directly to a private byte matcher and keep the
  normal compile and cache limits.
- The Mapbox and Vercel predicates use fixed buffers, do no I/O, and stop as
  typed partial scans on budget or cancellation. The tokenizer check verifies
  the source hash, size, licenses and every derived byte; runtime input
  cannot supply a vocabulary.

See [Rule authoring](rule-authoring.md).

### Decoders and locations

- Cancellation is checked between decode steps, not inside one transform.

### Files and directories

- Files can change during a scan. A complete target is bounded input, not a
  file system snapshot.
- Streaming input has no limit unless the caller sets one.
- Budget reservations can reduce concurrency. Producer buffers and single
  metadata fields are not counted.
- Memory grows with the number of detection threads (`--jobs`, which has
  no fixed maximum) and with the directory reader threads (up to 2 in the
  CLI). The walking thread still makes every path, size and symbolic link
  decision before a file is opened. Every thread is joined before the scan
  returns. See [Source runner budgets](engine-internals.md#source-runner-budgets)
  and [Directory reader threads](engine-internals.md#directory-reader-threads).
- Intentional exclusions stay separate from coverage failures, and a failed
  complete target publishes no partial prefix.

### Archives

- A 7z member that ends before its declared length is accepted by default.
  Callers can require the declared lengths.
- Compressed RAR3 and RAR5 decoding and all 7z decoding rely on catching
  panics. These paths are rejected under `panic=abort`. A panic in the scan of a 7z member
  is raised again after the decoder returns.
- Allocation failure can still abort.
- Members are scanned while they are read. A CRC or length check that fails
  at the end of a member, or a later damaged part, is reported after the
  bytes before it were scanned. A complete target is published only after a
  read without failure.
- ZIP, 7z, Zstandard and LZ4 input that is not a file on disk is copied to a
  spool: memory up to 1 MiB, then a temporary file. Temporary files are
  created with `create_new` in the system temporary folder (`TMPDIR`, `TMP`
  or `TEMP`) under an unpredictable name, with mode `0600` on Unix. On Unix
  the name is removed right after creation; on Windows the file is opened
  with no sharing and delete-on-close. After unlinking or opening for deletion
  on close, process exit reclaims the storage. A process killed before the
  Unix unlink can leave the named file behind. The spool limit
  bounds the bytes held at once by one traversal. A memory-backed temporary
  folder turns spool files into memory use.
- A RAR3 PPMd block header sets the model size, up to 256 MiB in the RAR
  format. The decoder compares it with a fixed 64 MiB limit
  (`MAX_PPMD_MODEL_BYTES` in `archive/rar.rs`) before it builds the model,
  and a larger model gives a limit issue for the member. The member limit
  does not lower it. Rustleaks keeps the model in larger structures than the
  reference decoder. The context count is capped at the model size divided
  by 12, and the suballocator bounds the state arrays and text. Memory is
  therefore at most a fixed multiple of the model size. The worst case
  measured so far took about 7 to 8 times the model size, about 450 MiB for
  a 64 MiB model. That is a measurement, not a limit. The structure sizes
  give the bound. Each 12-byte unit holds at most one context (56 bytes) and
  two states (24 bytes each). `Vec` growth can double each array, a state
  array has a minimum capacity of 4, and the allocator and the temporary maps
  of the free-block merge pass add more. That is at most about 34 bytes for each model byte, about
  2.1 GiB for a 64 MiB model. A RAR archive inside a RAR archive keeps the
  outer decoder and its model while the inner member is read. With
  `--max-archive-depth N`, nested RAR archives can hold up to N models at
  once, so the totals above are multiplied by N. The CLI does not cap N.
- The XZ decoder sizes its dictionary from the stream header without a
  Rustleaks limit. Bzip2 blocks are at most 900 kB, and large-window Brotli is
  rejected.

### Git and links

- Git is an external program. Behavior depends on the installed Git and the
  host file system.
- The scanned repository's Git configuration and attributes still apply,
  apart from the textconv, external diff, fsmonitor and signature programs
  that the source turns off. `--log-opts` can turn them back on. A worktree
  `git diff` (`--pre-commit`) still runs the repository's clean filters
  (`filter.<driver>.clean` and `.process`), whose output replaces the
  content that is scanned, as it does for `git add`.
- History and staged scans read Git attributes from the empty tree
  (`attr.tree`) and run Git without `GIT_ATTR_SOURCE`, so the repository's
  `.gitattributes` cannot mark a text file as binary (`-diff` or `binary`)
  to keep it out of the patch. Git then decides from the content, so a file
  with a NUL byte near its start is binary even when `.gitattributes` marks
  it as text (`diff`). Git before 2.43 ignores `attr.tree`. Attributes from
  `.git/info/attributes`, `core.attributesFile` and the system file still
  apply. A worktree `git diff` (`--pre-commit`) keeps all attributes. In
  each of these cases Git shows no patch for a binary file, and the scan
  reads it only when it is an archive, with no issue.
- Fuzzing covers the patch parser in process. It does not run Git. Each
  input is also parsed in one-byte and varied chunks, which must give the
  same result as the whole input.
- Git output is parsed while Git runs. Memory follows the largest file record
  of one commit. Commit identities that the runner keeps for its count grow
  with the history, up to 100,000,000 commits.
- An archive blob streams from `git cat-file` into an archive spool. Over its
  limit, Git is stopped and reaped, and the blob is skipped with an issue.
- With several history processes (up to 6 in the CLI), a scan starts more
  Git children with the same executable and environment. Commit names reach
  `git log --stdin` only after they are checked to be hexadecimal object
  names, because `--stdin` also accepts options. Each process maps the
  repository's packs, so memory grows with the process count. Every child is
  killed and reaped on stop, error and cancellation. See
  [Git history processes](engine-internals.md#git-history-processes).
- `rustleaks-sources` starts its child processes one at a time. On macOS and
  other targets without `pipe2`, a child started while another thread
  creates a pipe can inherit that pipe, and two `git log` processes that
  hold each other's input open wait forever. A program that embeds
  `rustleaks-sources` and starts its own children on other threads during a
  history scan can still cause this.

### Reports and CLI

- Reports keep finding values when the user asks for them.
- CSV does not neutralize spreadsheet formulas. Do not open an unreviewed CSV
  in a spreadsheet.
- CSV and template reports keep control characters from paths, rule IDs and
  other fields. JUnit replaces C0 controls but keeps C1 controls. Print
  these reports to a terminal only when the input is trusted.
- Only the last component of the report path is checked for a symbolic
  link. Links in parent folders are followed.
- An existing regular file at the report path is replaced in place and
  keeps its owner and mode. In a folder that other users can write to,
  another user can create that file first and read the report, unless the
  kernel refuses the open. The existing entry is opened with `O_CREAT`, as
  `File::create` opens it, so Linux `protected_regular` and
  `protected_fifos` apply in sticky folders. A hard link at the report path
  is written through.
- The standard library has no portable `O_NOFOLLOW` or `O_NONBLOCK`, and
  Rustleaks adds no dependency for them. A link swapped in between the
  check and the open is followed: a missing target is created empty with
  mode `0600`, and a named pipe with no reader blocks the report write.
  The device and inode check after the open then refuses the file, so no
  report is written to it and nothing is truncated. The same check refuses
  a new file created in place of a removed entry.
- On Unix, `/dev/stdout`, `/dev/stderr` and `/dev/fd/N` are opened by name
  and follow links. On Windows, DOS device names such as `NUL` and `CON`
  and `\\.\` paths are opened by name, because Windows gives no file
  information for a device handle. On Windows, a new report gets the
  folder's default permissions, and the check of an existing file compares
  only its type, because the standard library has no stable file identity
  there; the open does not follow a link.
- A baseline file can be up to 256 MiB. The parsed entries can take more
  memory than the file. The user chooses the path.
- `--verbose` output and report files are an explicit disclosure.

### C ABI and bindings

- The library checks for null and misaligned pointers only. A freed,
  foreign or wrong handle, a wrong length or freeing an engine while it
  scans is undefined behavior. The wrappers own every handle, clear their
  field before they free it, and wait for running scans before they free an
  engine.
- A caught panic returns `RUSTLEAKS_ERROR_PANIC` with a fixed message, but
  the process panic hook still runs; by default it prints the panic message
  to standard error.
- Allow comments are honored by default, as in `rustleaks-core`, so text
  that someone else writes can hide its own findings. The binding docs tell
  callers to turn them off for such text.
- Starting a thread can fail in a restricted process. Engine creation then
  fails with `RUSTLEAKS_ERROR_ENGINE`.
- Inputs and findings are copied into wrapper memory and are not erased.
- Each finding's fingerprint holds its own copy of the path, and the
  finding payload budget does not count it. A path of 32,768 bytes and
  100,000 finding records give about 3.3 GB of fingerprints in the library
  and again in the wrapper; the finding record budget bounds it.

### Node addon and package

The controls of the table row in detail:

- Configuration, rule IDs, strings, bytes, paths and option values from
  JavaScript are untrusted.
- Node-API functions are declared by hand only in `src/node/sys.rs`, which
  a test compares with the headers of each pinned Node line.
- Options are read and checked in TypeScript, so only numbers, strings,
  typed arrays and handles reach native code, and no user getter or Proxy
  runs while native code holds a pointer.
- A byte input is copied out of its typed array in the call, a string is
  encoded on the JavaScript thread, and the result is copied into a new
  `ArrayBuffer`.
- Handles are type-tagged, with tags that mix in an address of the image,
  so a forged object or a handle of another addon image is rejected. Each
  box is taken back once, by its finalizer or its completion callback.
- Jobs on Node's pool threads hold no Node handle and call no Node
  function. Every callback runs inside `catch_unwind`, and no `Error`
  object is made natively.
- The image stays loaded: `-z nodelete` on glibc, pinned on macOS and
  Windows. On Windows the Node-API functions are looked up, without loading
  a module, in the executable or else in a loaded `node.dll` or
  `libnode.dll`. When one is missing, the addon registers only
  `missingNodeApi`, the name of the first missing function.
- `maxInputBytes`, `maxResultBytes` (checked before the buffer is
  allocated), `maxQueuedBytes`, `workers` and the path limit bound each
  scan. The defaults are in [C ABI threads and
  limits](engine-internals.md#c-abi-threads-and-limits).
- `secret`, `match` and `line` are left out of `console.log`,
  `util.inspect` and `JSON.stringify`, and `postMessage` and
  `structuredClone` are refused for engines, results and findings.

Known limits:

- The addon checks the type of each argument, the slot counts and the
  handle tags. For the rest it trusts the TypeScript code of the same
  version: for example, only the TypeScript code compares `workers` with
  the size of the pool.
- A caught panic settles the Promise with a fixed message, but the process
  panic hook still runs, as for the C ABI.
- `process.exit()` and `worker.terminate()` wait for running scans and
  builds and do not cancel them. A scan with no timeout can delay exit.
- Scans share Node's thread pool with file system, DNS, crypto and zlib
  work. Busy workers can delay that work, and that work can delay scans.
- Inputs, results and findings live in JavaScript memory and are not
  erased. A finding's secret, match and line stay readable through its
  getters.
- Fingerprints hold the path and are part of the result buffer, so long
  paths reach `maxResultBytes` with fewer findings.

### Dependencies

- A vet exemption is not an audit. Ordinary exemptions need review by their
  recorded date. The standing `compcol` exemption needs review when its
  enforced scope changes. See [Security checks](security-checks.md).
- Dependency unsafe code stays inside the documented safe API boundary.

### Bazel, CI and releases

- Local caches are not a trust boundary for release provenance.
- Native profile and fuzz evidence is specific to the host and workload.
- Remote cache and untrusted CI execution policy are release requirements.
- Only artifact builders get attestation permission, with one exception:
  the PyPI job of `publish-python.yml` has `attestations: write` beside
  `id-token: write`, because PyPI accepts a wheel's PEP 740 attestation
  only from the workflow of its trusted publisher. In that job the pinned
  `actions/attest` signs each wheel before the job asks PyPI for an upload
  token, and the same job could ask for one. Other publication jobs get
  only what their action needs.
- A PEP 740 attestation says that `publish-python.yml` in this repository
  uploaded the wheel. It does not say how the wheel was built; the build
  provenance attestation of the wheel, made by `bindings.yml` in the
  release dry run, does. Neither says that the code is safe, and pip does
  not check either one.
- The trusted publishers of crates.io, PyPI and npm match the repository,
  the workflow file and the environment, not the branch. So the `release`
  environment must keep its required reviewer and allow deployments from
  `main` only: without the branch rule, a workflow changed on another
  branch could publish. `verify_public.sh` checks after the publish that
  npm provenance names `refs/heads/main`.
- The packaging App key is the only stored workflow secret. Two jobs read
  it: the `publish` jobs of `packages.yml` and `publish-go.yml`, both in the
  `release` environment. Anyone who can approve a `release` environment job
  can push to the tap, the bucket and `rustleaks-go`, which changes what
  `brew install`, `scoop install` and `go get` give users. Neither job runs
  Rustleaks code, a setup action or a Cargo build, so no build script runs
  beside the key. They trust Git and the GitHub CLI of the hosted runner
  image. The Scoop install check runs the pinned Scoop installer, which
  downloads Scoop and its main bucket without a pin, in a job with no
  credential.
- A published Go version, PyPI file name or npm version can never be
  replaced: the Go checksum database keeps the hashes, and PyPI and npm
  refuse the same file name or version again. A mistake needs a new
  version; see [Rollback](releasing.md#rollback).
- The release dry run builds the `.rpm` with the `rpmbuild` of the runner
  image, which is not pinned, in the glibc jobs that can request
  attestations. The job log records `rpmbuild --version`. The `.rpm` check
  compares the package with the archive, but does not prove which
  `rpmbuild` wrote it. The check uses rpm 4.14 of AlmaLinux 8, which does
  not know the scriptlet tags that later rpm versions added, such as
  `%preuntrans`. So it also reads the tag numbers of the package header and
  refuses every script, interpreter and trigger tag.
- Each release still needs a hosted run, an approved publication path and an
  explicit decision.

## Secret handling

The engine returns the matched secret, because that is its purpose. Callers
must treat findings, baselines, fragments and reports as sensitive.

- `Debug` output of these types shows structure, lengths, locations and
  counts, but not the bytes. Callers still decide whether that metadata may
  go to a given log or service.
- `Finding::redacted` masks the primary secret in the secret, match and
  line fields, and replaces the whole line of a decoded finding. It does
  not redact required findings and is not safe for disclosure.
- `Finding::without_detected_secrets` removes detected secret bytes
  recursively and drops a kept fragment. Other metadata can still hold
  sensitive content. Give a trust boundary a narrow projection that the
  caller owns.
- The CLI applies `--redact` before verbose and report output. A report path
  or `--verbose` is an explicit request to disclose finding fields. Use
  `--redact` in automation.
- Finding and fragment buffers use normal Rust ownership. Clones copy the
  bytes, and dropping them does not zero memory. Do not claim memory erasure.
- Errors, warnings, summaries, dependency output, fuzz artifacts and crash
  reproducers must not contain real credentials. Fuzz seeds and regressions
  use synthetic values. Raw crash and audit artifacts stay private until
  reviewed.

## Abuse cases

| Input | Expected result |
| --- | --- |
| Malformed configuration, regex, template, archive, Git output or report value | Structured error or documented bounded partial result |
| Too much nesting, expansion, history, entries, paths, files, matches or findings | Stop at an explicit limit, without integer wrapping |
| Absolute paths, parent traversal, unsafe links, devices, Git options in place of a revision or path, repository hooks or config | No escape from the logical boundary |
| Cancellation or timeout | Owned work stops, Git children are killed, every child and worker is reaped |
| Change in dependencies, features, sources, unsafe code, native code, build scripts, licenses, advisories or vet policy | A local policy check fails until reviewed |

## When to review again

Repeat the full review after a change to any of these:

- a parser, the regex backend, a decoder or an archive codec;
- a Git command, a reporter or CLI output;
- the public API, a feature or a lockfile;
- the dependency policy or the Bazel module; or
- a workflow or the release process.

A minimized fuzz failure must become an ordinary regression test before its
artifact is deleted. A platform claim needs native execution on that
platform; cross-compilation alone is not runtime evidence.
