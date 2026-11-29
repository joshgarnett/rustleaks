# Releasing

This page is for maintainers. It lists the steps to check and publish a
release. It does not authorize a release. Only `rustleaks-core` is
published to crates.io. The CLI ships as release archives, as `.deb` and
`.rpm` packages for the Linux glibc targets, and through the Homebrew tap
`joshgarnett/homebrew-tap` and the Scoop bucket `joshgarnett/scoop-bucket`.
The Go package is published to `joshgarnett/rustleaks-go`, the Python
package to PyPI as `rustleaks`, and the Node package to npm as `rustleaks`
with eight platform packages `@rustleaks/binding-<suffix>`. All of them use
the release version. The Python package uses its [PEP 440
form](#python-version).

[Release checks](release-checks.md) says what each release workflow checks.
The workflow files hold the exact steps.

## Approvals

Each of these actions needs its own maintainer approval: selecting a
version, creating a GitHub release or tag, publishing a crate, pushing to the
tap and bucket, changing a release or trusted publishing setting, and using a
credential. Pushing a commit or tag to `joshgarnett/rustleaks-go`,
uploading to PyPI, and publishing to npm need their own approval too. A
successful local or hosted dry run is not approval. The release
checks need no approval, because they cannot publish, tag or use a registry
token.

Ask with the [approval packet](#approval-packet). Name the exact version,
candidate, dry run ID and external action in the request. Crates.io
publication, the GitHub tag or release, the package manager push, the
`rustleaks-go` push, the PyPI upload and the npm publication are separate
actions. Each approval must name the action it covers. An
approval stays valid for that unchanged action while its checks run; do not
ask again. A changed value, a wider scope or a different retry needs new
approval.

## Release settings

These settings live outside the repository. A local check cannot see them,
so check them before a release and after any change to them. Each change
needs its own approval.

- The `release` environment requires a maintainer's review and allows
  deployments from `main` only. The trusted publishers of crates.io, PyPI
  and npm name the repository, the workflow file and the environment, not
  the branch, so this branch rule is what keeps a publish job from running
  for another branch. Keep both rules.
- The `PACKAGING_APP_ID` variable and the `PACKAGING_APP_PRIVATE_KEY`
  secret are in the `release` environment. The `rustleaks-packaging` App is
  installed on `homebrew-tap`, `scoop-bucket` and `rustleaks-go` with
  contents write. No branch protection on `main` of those repositories
  rejects the App's push.
- The crates.io trusted publisher of `rustleaks-core` is owner
  `joshgarnett`, repository `rustleaks`, workflow `publish.yml` and
  environment `release`.
- The PyPI trusted publisher of `rustleaks` is this repository, workflow
  `publish-python.yml` and environment `release`.
- Each of the nine npm packages has one trusted publisher: repository
  `joshgarnett/rustleaks`, workflow `publish-node.yml`, environment
  `release`, with `npm publish` allowed (`npm trust github
  --allow-publish`). Each package requires 2FA and disallows tokens
  (`npm access set mfa=publish`), which blocks npm tokens but not trusted
  publishing.

npm allows one trusted publisher configuration per package: revoke an older
one with `npm trust revoke` first. A new configuration expires unless it
sees a publish within 2 days, and an expired one cannot be edited: delete it
and create it again. So set up a new or recreated configuration on the day
of a release. npm can set a trusted publisher only on a package that
exists, so a new package, such as a new platform package, first needs a
`0.0.0` placeholder published by hand.

## Checklist

### 1. Prepare the candidate

- [ ] The maintainer approved the version.
- [ ] These files name that version:
      - `[workspace.package]` in the root `Cargo.toml`;
      - the `=VERSION` path dependency pins in
        `crates/rustleaks-cli/Cargo.toml`, `crates/rustleaks-eval/Cargo.toml`,
        `crates/rustleaks-ffi/Cargo.toml`, `crates/rustleaks-report/Cargo.toml`
        and `crates/rustleaks-sources/Cargo.toml`;
      - the `module()` version in `MODULE.bazel` and `RUSTLEAKS_VERSION` in
        `bazel/rust_crate.bzl`;
      - `CHANGELOG.md` and the Status section of `README.md`;
      - the install examples in `docs/user/getting-started.md`,
        `docs/user/ci.md`, `docs/user/library.md` and
        `docs/user/python.md`;
      - `packageVersion` in `bindings/go/library.go` and the `go get`
        lines of `bindings/go/README.md`;
      - `version` and the eight `optionalDependencies` in
        `bindings/node/package.json`, and the `rustleaks@VERSION` installs
        of `docs/user/node.md`; and
      - in the [PEP 440 form](#python-version), `RUSTLEAKS_PYTHON_VERSION`
        in `bazel/rust_crate.bzl`, `version` in
        `bindings/python/pyproject.toml` and `__version__` in
        `bindings/python/src/rustleaks/_version.py`.

      `cargo xtask build-system-check`, which `just test` runs, fails when
      `MODULE.bazel`, `RUSTLEAKS_VERSION`, `bindings/go/library.go` or the
      `go get` lines of `bindings/go/README.md` or
      `bindings/node/package.json` differ from the Cargo version, or when
      one of the three Python versions differs from its PEP 440 form. The
      Node and Python package tests fail when an install in
      `docs/user/node.md` or `docs/user/python.md` names another package
      version. The platform package manifests come from
      `release/node/templates/` and name no version of their own.
- [ ] `cargo xtask pins check` reports no dead URL and no failure. Other
      newer releases are updated in an approved pull request, or left with
      the reason in the approval packet. See [Pinned tools and
      downloads](dependencies.md#pinned-tools-and-downloads).
- [ ] The generated files that name the version are regenerated:
      `just deps-repin` (`Cargo.lock` and `cargo-bazel-lock.json`),
      `cargo xtask generate vet-inventory`,
      `cargo xtask release-artifact notices`,
      `bazelisk run //crates/rustleaks-eval:rustleaks_quality -- baseline`
      (`testdata/quality-corpus/baseline-v1.json`) and
      `bazelisk run //bindings/python:readme` (`bindings/python/README.md`,
      the PyPI page, from `docs/user/python.md`) and
      `bazelisk run //bindings/node:readme` (`bindings/node/README.md`, the
      npm page, from `docs/user/node.md`).
- [ ] `DEFAULT_CONFIG_SHA256` in `rustleaks-core` and `DEFAULT_RULES_SHA256`
      in `xtask` agree.
- [ ] The candidate is merged to `main`.

### 2. Run the local checks

From a clean clone of the candidate commit:

```sh
cargo fetch --locked
just ci
just security
just fuzz-smoke
just release-dry-run
```

- [ ] All commands pass.
- [ ] `cargo xtask qualify` passes on the clean, committed candidate.
- [ ] `cargo-semver-checks` passes for `rustleaks-core` against the latest
      version on crates.io, and a person reviewed the API change. See the
      [public API README](../../testdata/public-api/README.md).
- [ ] A [scanner comparison](comparison.md) of the previous release with
      this candidate commit shows no unexplained time, memory or finding
      regression. A comparison of an earlier commit does not count.

`cargo fetch --locked` downloads the exact locked registry inputs, so the
package and external consumer checks then run offline. [Security
checks](security-checks.md) lists what `just ci` and `just security` run.
`just release-dry-run` inspects the package archive, builds clean external
Cargo and Bazel consumers, and runs the locked Cargo publish check without
upload. `cargo xtask qualify` checks that the candidate tree is clean and
committed, runs the bounded composite resource tests, compares the public
API with the snapshot and builds with the minimum supported Rust version.

To compare the two builds, list the previous release archive and an
optimized build of the candidate commit in a private tools manifest (see
[Tools manifest](comparison.md#tools-manifest)), then run on a quiet host:

```sh
just compare run --tools TOOLS --lanes defaults \
  --workloads benchmarks/comparison/workloads/synthetic.json \
  --workloads benchmarks/comparison/quality/labeled.json \
  --cache-root CACHE --output PRIVATE_RUN --baseline PREVIOUS_ID
```

`CACHE` holds the generated workloads (see
[Comparison workloads](comparison-workloads.md) and
[Comparison quality inputs](comparison-quality.md)). The defaults are the
quick settings: 1 warmup and 3 measured runs per cell.
Read `report.md` in the run folder for time and memory ratios and for
finding counts that changed.

### 3. Run the hosted dry run

- [ ] Dispatch `Release Dry Run` with the full 40-character candidate commit
      and the version.
- [ ] Every job passes. See
      [Non-publishing release candidate](#non-publishing-release-candidate).
- [ ] The PEP 740 attestations of the dry run's wheels pass the [check
      before publishing](#checking-the-pep-740-attestations-before-publishing).
- [ ] The CodeQL run for the candidate's push to `main` is green.

### 4. Ask for approval

- [ ] Prepare the [approval packet](#approval-packet).
- [ ] Get a separate [approval](#approvals) for the crates.io publication,
      for the GitHub release, for the package manager push, for the
      `rustleaks-go` push, for the PyPI upload and for the npm
      publication.

### 5. Revalidate just before publishing

- [ ] The candidate is still the clean current `main` commit, with the
      approved version.
- [ ] The dry run passed for that commit, and its artifacts have not expired.
- [ ] Every required branch check is still green.
- [ ] The current package is byte-identical to the package kept by the dry
      run.
- [ ] Evidence that can change without a source edit, such as the advisory
      database result, is still fresh.
- [ ] The [release settings](#release-settings) are in place.

The release checks are bound to the candidate commit and tree. Reuse a
successful result while the commit, version, lockfiles, workflow definitions,
package bytes and release inputs are unchanged, and do not run the full local
suite again only because the candidate moves from checking to publication.
If any item above fails, or one of those inputs changed, run the affected
checks and a new dry run. Each publish workflow repeats the identity, dry
run and package byte checks before it uses a credential.

### 6. Publish

- [ ] Dispatch `Publish Crate` with the candidate commit, version and dry run
      ID. See [Publishing the crate](#publishing-the-crate).
- [ ] Dispatch `Publish GitHub Release` from `release.yml` with the same
      values. See [Publishing the GitHub release](#publishing-the-github-release).
- [ ] After its eight verification jobs pass, dispatch
      `Update Package Managers` from `packages.yml` with the version and
      `publish` set. See
      [Updating the package managers](#updating-the-package-managers).
      Skip this item for a pre-release while the tap and bucket hold a
      stable release: a pre-release is not pushed to them.
- [ ] After the GitHub release, with its
      `rustleaks-VERSION-corresponding-source.tar.gz`, is published and while
      `main` is still the candidate, dispatch `Publish Go Module` from
      `publish-go.yml` and `Publish Python Package` from
      `publish-python.yml` with the candidate commit, version and dry run
      ID. Both refuse a version without that release. See
      [Publishing the Go and Python packages](#publishing-the-go-and-python-packages).
- [ ] Under the same conditions, dispatch `Publish npm Packages` from
      `publish-node.yml` once with the same values, and approve its two
      publish jobs in the `release` environment, as [Publishing the npm
      packages](#publishing-the-npm-packages) describes.

### 7. Verify

- [ ] All eight native verification jobs of the release workflow pass.
- [ ] Registry owner and metadata are correct.
- [ ] The downloaded `.crate` matches the expected hash.
- [ ] The external Cargo and Bazel consumers build against the registry
      version.
- [ ] Every GitHub artifact attestation and checksum verifies.
- [ ] Unless the package managers were skipped for a pre-release, the
      Homebrew and Scoop install jobs of `Update Package Managers` pass,
      and its push job updated both repositories.
- [ ] The `verify` job of `Publish Go Module` passes: the Go checksum
      database has the dry run's hashes for all nine modules. Announce the
      Go version only after it passes.
- [ ] `Publish Python Package` found all eight wheels on PyPI with the dry
      run's SHA-256, each with PEP 740 provenance from
      `publish-python.yml`.
- [ ] The `verify` job of `Publish npm Packages` passes: the registry
      serves all nine tarballs with the dry run's bytes, the dist-tag and
      provenance from `publish-node.yml`.
- [ ] On a clean machine, `go get github.com/joshgarnett/rustleaks-go@vVERSION`
      and `python -m pip install rustleaks==PYTHON_VERSION`, with the
      [Python version](#python-version), install the release, and a scan
      finds a synthetic key.
- [ ] The [npm demo](#npm-demo) passes on macOS, Debian glibc, and Alpine
      musl on amd64 and arm64.
- [ ] On a clean machine for each channel, the release installs and
      `rustleaks --version` prints it: Homebrew on macOS and Linux, Scoop on
      Windows, the `.deb` on Debian or Ubuntu and the `.rpm` on Fedora or
      Red Hat Enterprise Linux. Where the previous release came from the
      same channel, upgrading to the new release works.

If anything differs from the approval packet, follow
[Rollback](#rollback).

## Workflows

### Non-publishing release candidate

`Release Dry Run` (`release-dry-run.yml`) runs after the candidate is merged
to `main`. It uses no protected environment, rejects any commit other than
the current `origin/main`, and receives no registry token, so it uses no
approval that protects a later publication. It keeps the source package, a
bundle for each of the eight targets and the binding packages as artifacts;
the publish workflows take their files from these. [Release dry
run](release-checks.md#release-dry-run) lists what it checks and emits. If a
job fails, find the cause, fix it in a new candidate if the source must
change, and run the dry run again.

### Approval packet

Before any external action, present:

- the exact version, commit and tree;
- the packages, artifacts and archive contents;
- native target evidence and command results;
- the public API comparison;
- compatibility and security risks;
- checksums, SBOM reconciliation and provenance;
- the npm dist-tag that the version gets: `next` for a version with a
  pre-release suffix, `latest` for a stable version that is not older than
  the version that `latest` names, and `latest-MAJOR.MINOR` for an older
  stable version; and
- the requested external actions, and the rollback or yank plan.

Stop if a required check is missing, failing, pending, stale or unexplained.
[Approvals](#approvals) says what the request must name.

### Publishing the crate

Dispatch `Publish Crate` (`publish.yml`) from `main` with the candidate
commit, version and `Release Dry Run` run ID. It requires the package bytes
that the dry run kept, and publishes with crates.io trusted publishing in
the protected `release` environment. Never store a registry token in the
repository, workflow configuration, artifacts or logs, and never add a
long-lived token as a fallback.

Cargo adds `.cargo_vcs_info.json` to a package built from a Git worktree. A
squash merge therefore changes the package bytes and checksum even when the
source is the same. The package built from the final `main` commit is the
release package; a branch package does not replace it.

### Publishing the GitHub release

For an approved `<version>`, the tag is `v<version>` and the release name is
`Rustleaks <version>`. Dispatch `Publish GitHub Release` (`release.yml`)
with the same candidate, version and dry run ID. Its protected `release` job
checks the kept bundles again and creates the release; it rebuilds nothing.
A version with a pre-release suffix, such as `0.2.0-rc.1`, becomes a GitHub
pre-release. For any other version, GitHub decides from the version and
date whether it becomes the latest release, so a fix for an older release
line may not become the latest.

The release holds 69 assets: the source package evidence, the evidence of
all eight targets, the GNU corresponding source and Linux packages, and
`rustleaks-bindings-VERSION.SHA256SUMS` with its attestation bundle
`rustleaks-bindings-VERSION.attestation.jsonl`, so users can check a wheel,
native library or npm tarball. Afterwards the workflow checks each target's
public assets and runs the published CLI on all eight native targets. All
eight jobs must pass.

If a verification job fails, the release and tag may already exist. Find the
cause and rerun only the failed verification jobs when a retry makes sense.
Do not rerun the publication job, recreate the tag or replace public assets
as an automatic fix.

### Updating the package managers

Dispatch `Update Package Managers` (`packages.yml`) from `main` with the
published version. Leave `publish` unset to check a release without
changing anything; set it, after approval, to push. The workflow writes the
formula and manifest from the attested archives and installs them on macOS,
Linux x86_64 and Windows. Homebrew on Linux ARM64 is not checked. Only when
`publish` is set and every job passed does its protected `publish` job push
them to `main` of the tap and bucket.

The push is not forced, so it fails if `main` moved. The two pushes are
separate: if the second fails, start a new run of the workflow with the same
version, which skips the repository that is already up to date. Do not use
"Re-run failed jobs": it reuses the commits that the old `check-channels`
job recorded, so the repository that was already pushed fails the check.

A pre-release pushed to the tap or bucket becomes what `brew install` and
`scoop install` give everyone, and the Scoop manifest's `checkver: github`
follows stable releases. So when a repository holds a stable release, do
not set `publish` for a pre-release: `check-upgrade` refuses it, and refuses
a version older than the one in either repository. A run without `publish`
still writes and installs the formula and manifest. A pre-release can
replace a pre-release, and a stable release can replace either. The Go
module and the Python and npm packages of a pre-release are published as
usual.

### Binding packages

The dry run's `bindings` job runs `Binding Packages` (`bindings.yml`), which
builds the Go, Python and npm packages of the candidate, checks them as a
user would on the eight native lanes, and keeps them as the artifact
`rustleaks-bindings-<version>-packages`. The publish workflows publish the
files of that artifact. [Binding packages](release-checks.md#binding-packages)
says what it checks. The weekly workflow runs it too, without attestations.

#### Python version

The Python package, its wheel file names and its PyPI release use the
PEP 440 form of the release version. `cargo xtask bindings python-version
VERSION` prints it, and the xtask checks use the same mapping:

| Release version | Python version |
| --- | --- |
| `X.Y.Z` | `X.Y.Z` |
| `X.Y.Z-alpha.N` | `X.Y.ZaN` |
| `X.Y.Z-beta.N` | `X.Y.ZbN` |
| `X.Y.Z-rc.N` | `X.Y.ZrcN` |

Any other pre-release suffix, and build metadata, has no Python version, and
the checks fail on it. So `0.3.0-alpha.1` is `0.3.0a1` on PyPI and in
`rustleaks-0.3.0a1-py3-none-<platform>.whl`. The native library reports the
release version, and the package compares the PEP 440 form of it with
`__version__`. The Go module, its tags and the GitHub release use the
release version itself, such as `v0.3.0-alpha.1`.

#### Checking the PEP 740 attestations before publishing

PyPI verifies an attestation only at upload, and rejects a wheel whose
attestation fails, which can leave a release with only some of its files.
So check the dry run's attestations before you ask for the PyPI approval.
The dry run signs them with the identity of `bindings.yml`, not
`publish-python.yml`, so this checks the bundle format, the conversion and
the signature, not PyPI's publisher match. The check needs network access:
it downloads the dry run artifact, and the verifier fetches the Sigstore
trust root.

Run the verifier from a scratch virtual environment outside the
repository. It is not a repository dependency. From the repository root,
with the dry run ID and versions of the candidate:

```sh
DRY_RUN_ID=12345678901
VERSION=0.3.0-alpha.1
PYTHON_VERSION=0.3.0a1
SCRATCH="$(mktemp -d)"
gh run download "${DRY_RUN_ID}" --repo joshgarnett/rustleaks \
  --name "rustleaks-bindings-${VERSION}-packages" --dir "${SCRATCH}/packages"
IDENTITY=https://github.com/joshgarnett/rustleaks/.github/workflows/bindings.yml@refs/heads/main
for wheel in "${SCRATCH}"/packages/wheels/rustleaks-"${PYTHON_VERSION}"-*.whl; do
  python3 -I release/python/upload.py attestation "${wheel}" \
    "${SCRATCH}/packages/pypi-attestations/$(basename "${wheel}").sigstore.json" \
    "${IDENTITY}" > "${wheel}.publish.attestation"
done
python3 -m venv "${SCRATCH}/venv"
"${SCRATCH}/venv/bin/python" -m pip install pypi-attestations==0.0.31
"${SCRATCH}/venv/bin/pypi-attestations" verify attestation \
  --identity "${IDENTITY}" "${SCRATCH}"/packages/wheels/*.whl
```

`upload.py` needs Python 3.11 or later. The verifier must print `OK` for
all eight wheels. It checks the Sigstore signature, certificate and
transparency log entry, and that the statement names the wheel's file name
and SHA-256 with the PyPI publish predicate. If it fails, fix the conversion
or the signing before any upload.

### Publishing the Go and Python packages

Publish the binding packages of a version only after its
[GitHub release](#publishing-the-github-release), while `main` is still the
release commit. Dispatch `Publish Go Module` (`publish-go.yml`) and `Publish
Python Package` (`publish-python.yml`) from `main` with the candidate
commit, version and dry run ID. Each one requires the published GitHub
release of the candidate with its corresponding source, and the dry run's
packages artifact; see [Publish
workflows](release-checks.md#publish-workflows). Neither one builds
anything.

`Publish Go Module` refuses a version that already has a tag in
`joshgarnett/rustleaks-go`, because a published Go version cannot be
replaced. Its `publish` job pushes the layout and all nine tags in one
atomic push. Its `verify` job then waits up to 45 minutes for the Go
checksum database to have the dry run's hashes for all nine modules. The
first lookup of a new version makes the Go module mirror fetch it, and the
mirror can keep a failed fetch for about 30 minutes. The job only reads, so:

- Fix a `verify` that failed on missing modules with "Re-run failed
  jobs" after 30 minutes. If a module is still missing, request
  `https://proxy.golang.org/MODULE/@latest` once, check that
  `https://sum.golang.org/lookup/MODULE@vVERSION` answers, and then rerun.
  That reruns only `verify`. Never start a new run of the workflow: its
  `check` job refuses a version that has tags.
- Before the workflow has pushed the tags, nobody may run `go get` or
  `go list -m` for the new version or open its pkg.go.dev page, because
  that request is what makes the mirror cache the version as missing.
- Do not announce the Go version before `verify` passes. Until then, a user
  can get it with `GOPROXY=direct` and
  `GONOSUMDB=github.com/joshgarnett/rustleaks-go`.

`rustleaks-go` must be public. It may be empty, with no branch and no tag:
then the workflow creates `main` with the first publication. A repository
that has refs but no `main` stops the workflow, and no tag in it may start
with `v` or `lib/` before the first publication. Its README is
`bindings/go/README.md`, and its CONTRIBUTING and SECURITY files come from
`release/go/`; they say that the repository is a published copy and that
issues, pull requests and security reports go to this repository.

`Publish Python Package` takes the release version, such as
`0.3.0-alpha.1`, and publishes its [Python version](#python-version). It
signs a PEP 740 attestation of each wheel and checks every one before the
first upload, so a bad bundle stops it before any file is on PyPI. PyPI
keeps the release metadata of the first upload and shows a warning when a
release has attestations for only some files, or when a project stops
uploading them or changes the publishing workflow. Keep the workflow file
name and repository, and upload every file of a release with its
attestation. A file name can never be uploaded again, so a release without
attestations keeps that state.

To withdraw a bad Go or Python version, follow [Rollback](#rollback).

### Publishing the npm packages

Dispatch `Publish npm Packages` (`publish-node.yml`) once from `main` with
the candidate commit, version and dry run ID. It has the same gates as the
other binding publish workflows and builds nothing. Its jobs run in order:

1. `check` checks the candidate, the release and the dry run, and chooses
   the dist-tag.
2. `publish-platforms` publishes the eight platform tarballs.
3. `check-platforms` checks the eight on the public registry with
   `release/node/verify_public.sh`.
4. `publish-root` publishes the root tarball, which depends on the eight.
5. `verify` checks all nine with `verify_public.sh`.

The two publish jobs run in the protected `release` environment, so each
waits for its own approval there. npm trusted publishing exchanges the job's
identity token for a short-lived publish token; no npm token is stored and
npm asks for no 2FA. The dist-tag is `next` for a version with a
pre-release suffix, so that `latest` never names an alpha. A stable version
gets `latest` only when it is not older than the version that `latest`
names, and `latest-MAJOR.MINOR` otherwise, so that a back-port never moves
`latest` back. Each publish job derives the tag again from each package's
document and stops if it differs from the `check` job's.

A publish job skips a tarball that the registry already lists with the
tested integrity, and stops on one listed with another integrity. So after
a partial publish, or a check that timed out, use "Re-run failed jobs";
never start a new run for the same version. A document that the registry
has not updated yet can make `npm publish` refuse a version that is
published already; rerun the failed job a few minutes later. The two check
jobs hold no credential and only read, so a rerun is safe. The header
comment of `verify_public.sh` says what it requires and how long it waits.

A published npm version is never replaced. To withdraw a bad version,
follow [Rollback](#rollback).

#### npm demo

After `verify` passes, install the release from the public registry with
scripts off and scan a synthetic key, on macOS and in containers:

```sh
mkdir demo && cd demo && npm init --yes >/dev/null
npm install --ignore-scripts "rustleaks@${VERSION}"
node -e 'require("rustleaks").createEngine().then(async (engine) => {
  const result = await engine.scanText("AWSToken = \"AKIA" + "LALEMEL33243OLIB\"\n");
  console.log(result.findings.map((finding) => finding.ruleId));
  await engine.close();
})'
```

Run the same in `docker run --rm -it node:24-bookworm-slim bash` (Debian
glibc) and in `node:24-alpine` (Alpine musl), each with
`--platform linux/amd64` and `--platform linux/arm64`, and with Node 26
images. Keep the demo files with the other demos of the release, outside
the repository.

### Rollback

If registry metadata, package contents, checksums, attestations, native smoke
tests or the public API differ from the approval packet:

1. Stop further publication.
2. Remove or quarantine the GitHub release assets. If the package
   managers were updated, revert the commit in `joshgarnett/homebrew-tap`
   and `joshgarnett/scoop-bucket`.
3. Withdraw the bad binding packages; none can be replaced:
   - A Go version cannot be removed or replaced: the checksum database
     keeps its hashes. Add a `retract` directive for it to
     `bindings/go/go.mod`, with the reason in a comment on the same line,
     such as `retract v1.2.3 // Published by mistake.`, and publish a new
     version; `go-layout` copies `retract` lines into the published
     `go.mod`. Never move, delete or reuse a tag in
     `joshgarnett/rustleaks-go`: Go users would get a checksum error, not
     the fix.
   - Yank a bad PyPI release, with a reason. pip then skips it unless a
     requirement pins that exact version. A file name can never be
     uploaded again, so publish a fixed release.
   - Deprecate a bad npm version with `npm deprecate` and publish a fixed
     version; its bytes cannot be replaced.
4. Follow the [incident response](incident-response.md) procedure.
5. Yank the crates.io version when new installs would create risk. Yanking
   does not delete the package and does not replace a fixed release, an
   advisory or coordinated disclosure.

Never move a tag or release that points to the wrong tree. Publish a factual
correction only after the incident review and a new explicit approval.
