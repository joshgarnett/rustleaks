# Release checks

This page is for maintainers and reviewers. It says what the release
workflows check and why. [Releasing](releasing.md) is the procedure to
follow. The workflow files in `.github/workflows/` and the `release-artifact`
and `bindings` commands of `crates/xtask` hold the exact steps; their header
and doc comments describe them.

## Release dry run

`Release Dry Run` (`release-dry-run.yml`) checks one candidate commit and
publishes nothing. It rejects any commit other than the current
`origin/main`, receives no registry token, and fails if either usual
crates.io token variable is set. Its package job and native matrix run
beside acceptance, Rust release checks, security, extended AddressSanitizer
fuzz, and worktree and history self-scan jobs. Its `bindings` job runs
[Binding packages](#binding-packages). The summary accepts the candidate
only when every job passes.

Every native job builds the CLI twice with separate Bazel output roots,
requires byte-identical binaries and bundles, then extracts each archive and
runs help and a redacted scan from the packaged executable. The `release-*`
configurations in `.bazelrc` build with `--compilation_mode=opt` and
`--stamp=no`. The Linux and macOS ones also set
`--@rules_rust//rust/settings:lto=fat` and
`--@rules_rust//rust/settings:codegen_units=1`. These settings make those
binaries smaller and their startup shorter (see the changelog). The Windows
configurations do not set them, because a macOS or Linux host cannot link
Windows binaries, so only the hosted dry run could prove them. Each job
emits:

- `rustleaks-<version>-<target>.tar.gz`;
- `SHA256SUMS` for the archive, SBOM and provenance predicate;
- a CycloneDX 1.6 SBOM for the target, with registry checksums and a
  reconciliation of the Cargo and Bazel graphs;
- an unsigned SLSA v1 dry-run provenance predicate;
- a signed GitHub SLSA provenance attestation for the archive, verified
  against the exact `main` commit and release workflow;
- a reproducibility proof and a release manifest; and
- on the two glibc targets, a `.deb` and an `.rpm` package. See
  [Linux packages](#linux-packages).

The source package is built twice into separate Cargo target folders,
compared byte for byte, and gets the same signed provenance check. The
package sets no docs.rs metadata, so docs.rs builds the documentation with
its defaults. The dry run builds the documentation with `--all-features`
and `RUSTDOCFLAGS="--cfg docsrs -D warnings"`, which give the same
documentation because the crate has no features and no `cfg(docsrs)` code,
and fails on any warning. It keeps the exact `.crate` archive and its file
list.

### Licenses and notices

Every native archive has a `licenses/` tree with a target-specific
`index.json`. It covers the release build graph, including the CLI root and
build and proc-macro inputs. It does not claim that every listed package is
linked at runtime. Reviewed runtime groups record their source identities and
targets. The root `LICENSE` and `NOTICE` keep their project meaning.

The notice sources are in `release/notice-inputs/`. The generated catalog and
the copies of the package notices are in `release/licenses/`. Runtime notices
are not copied there: a bundle takes them from
`release/notice-inputs/runtime/`, at the same `licenses/runtime/` paths.
Regenerate and check the catalog with:

```sh
cargo xtask release-artifact notices
cargo xtask release-artifact notices --check
```

Generation reads all eight target-filtered Cargo graphs and the
checksum-verified locked `.crate` archives from the local Cargo cache. It
uses the current workspace bytes, including uncommitted edits; preparation
uses the candidate's Git blobs. Preparation and verification never download
notices. CI and release acceptance run `notices --check` after downloading
the locked archives. Notice files are inside the archive and covered by its
checksums and attestation.

The runtime notices are reviewed by hand in
`release/notice-inputs/runtime/catalog.json`. Generation and preparation
check that its Rust components name the Rust version that
`rust-toolchain.toml` pins and share one Rust revision, and that its components from Bazel modules name
the versions in `MODULE.bazel` and the registry hashes in `MODULE.bazel.lock`.
So a toolchain or module update fails until those notices are reviewed again.
Each document of the two glibc components records `linking_exception`,
which generation requires to be true exactly when the notice text grants
glibc's linking exception. The field stays in the document's `origin` in
`index.json`.

Notice collection is attribution evidence only. Any other source or
redistribution requirement stays part of the release checks.

### Archive verification

The native verifier, `release-artifact verify`, checks raw tar metadata and
the exact expected paths and sizes before it reads any payload. Limits are 128 MiB per binary,
256 MiB per decompressed archive, 4,096 regular files and 4,096 bytes per
path. The binary size must match the reproducibility proof.

GNU manifests record the highest `GLIBC_X.Y` symbol version found in the
binary. Musl archives must have no ELF interpreter and no dynamic `NEEDED`
entry. The GNU binaries must be PIE with an interpreter, and the x86_64 musl
binary a static PIE. Rust's `aarch64-unknown-linux-musl` target links a
static executable that is not PIE, so the check requires only static
linking there.

A macOS binary must be a thin 64-bit Mach-O executable for the target's CPU
with one `LC_UUID` load command. dyld on recent macOS refuses to start an
executable that is linked against a recent SDK and has no UUID, and the
hosted macOS runners do not enforce that, so a binary without one passes
every smoke test there. The hermetic `ld64.lld` derives the UUID from a hash
of the linked output, so the two isolated builds stay byte identical. The
native Linux and macOS CI lanes run the same check,
`release-artifact check-executable`, on their CLI build, and
`release-artifact verify` runs it on the executable inside the archive. The
bindings dry run applies the `LC_UUID` check to the installed macOS library.

### Linux packages

The two glibc lanes build `rustleaks-<version>-<target>.deb` and `.rpm`
with Bazel `rules_pkg` (`//release/linux-packages`). The packages hold the
archive's bytes and nothing else. `release-artifact package-input` writes
the verified archive's binary, documents and the Debian `Depends` value
(`libc6 (>= X.Y)` from the measured glibc baseline), and Bazel packages
them. The `.rpm` uses the host `rpmbuild` with stripping, debug packages,
build-ID links and other post-install changes turned off.
`release-artifact add-packages` adds both packages to the bundle and binds
their SHA-256 in `SHA256SUMS`, the provenance subjects and the manifest.
`release-artifact verify` checks only these checksums of the packages,
because it also runs where `dpkg-deb` and `rpm` are missing.

Each Bazel root packages its own bundle, so the bundle comparison also
proves both packages reproducible. The lane then checks the `.deb` on
Debian 10 and the `.rpm` on AlmaLinux 8, which have glibc 2.28.
`release-artifact package-contents` writes what the packages must hold from
the verified bundle, and `release/linux-packages/check_package.sh` reads
each package with `dpkg-deb` or `rpm` before it installs it. A package must
install exactly the archive's binary at `/usr/bin/rustleaks` and its
documents under `/usr/share/doc/rustleaks`, owned by root, with fixed modes.
It must have no maintainer scripts, triggers or file capabilities, and no
relations other than the libc `Depends` of the `.deb` and, for the `.rpm`,
its own `Provides` and the `Requires` that `rpmbuild` adds. The script then
installs the package, checks the SHA-256 of every installed file, runs the
binary, and removes the package. A package version is the release version
with `~` in place of `-`, so that a pre-release sorts before its release.

### Windows runtime providers

Each Windows lane uses fresh Bazel roots, rejects stale linker maps, and
captures linker maps and library search traces for the CLI. Each native
library must have one observed provider path that matches the reviewed MSVC
and SDK identities and file hashes. A missing, changed, extra or ambiguous
provider stops packaging.

Hosted runners update MSVC on their own schedule. The linker's toolset may be
the reviewed version or a newer toolset with the same major version, from the
same Visual Studio edition and major version. For a newer toolset, each MSVC
file must have the reviewed path and role under the new toolset folder, and
the collector records its actual hash and size. Windows SDK files stay
pinned. Review the Microsoft terms again when Visual Studio or the MSVC
major version changes.

Provider identities are bound into the signed notice index and the release
manifest. The raw Windows evidence is kept as the artifact
`runtime-provider-evidence-<target>-<candidate>`. It is not a public release
asset.

### GNU corresponding source

GNU bundles also contain `rustleaks-<version>-corresponding-source.tar.gz`
and `source-relink.json`. The source archive holds the application source and
the pinned glibc sources, patches, generated headers and build recipes. Each
GNU lane builds from that source, checks that its binary matches the release
binary, changes the startup code, rebuilds and runs a smoke test. Packaging
fails if this proof is missing or does not match. The two GNU lanes must
produce the same source archive.

The same source archive covers `librustleaks_ffi.so` in the two
`manylinux_2_28` wheels and `rustleaks.node` in the two GNU npm platform
packages of the version. Both link the glibc nonshared `stat64` and
`fstat64` wrappers. The
[reconstruction instructions](../../release/corresponding-source/README.md)
describe the materials and also show how to relink them. The relink proof
covers the executables only, which link glibc startup code without the
linking exception. Every glibc object in the wheel's library and the addon
is built from a source with glibc's linking exception, and the instructions
list them. `node-addon-check` and the wheel check of the bindings dry run
fail when the library holds a glibc object that is not listed as built
from such a source. They also fail when its glibc objects differ from the
ones that the instructions record for it (see
`crates/xtask/src/bindings/glibc.rs`).
The binding publish workflows require the GitHub release with this
archive first (see [Publishing the Go and Python
packages](releasing.md#publishing-the-go-and-python-packages) and
[Publishing the npm packages](releasing.md#publishing-the-npm-packages)).
Source download is an
explicit, pinned `release-artifact fetch-source` step before offline
preparation. Public verification on GNU targets downloads the source archive
and relink proof and checks their bindings before it extracts or runs the
executable.

## Binding packages

`Binding Packages` (`bindings.yml`) builds and checks the Go, Python and npm
packages of one commit. The release dry run and the weekly workflow call it,
it can run by hand, and it runs on a pull request that changes `bindings/`,
`crates/rustleaks-ffi/`, `release/go/`, `release/python/`, `release/node/`,
`crates/xtask/src/bindings*` or the workflow itself. A pull request builds
its head commit with the version in `Cargo.toml`, and its jobs are not
required checks. It publishes nothing and uses no credential. Only the
release dry run sets its `attest` input.

- Each native lane builds `//release/native:all`, `//release/python:wheel`
  and the Node addon with the lane's `release-bindings-*` config from
  `.bazelrc`. Those are the lane's release settings, except that musl lanes
  build for `//platforms:linux_<cpu>_musl_c`, so the shared library links
  the shared musl libc. The Go archive leaves out the LLVM bitcode sections
  of Rust's standard library objects, because Go refuses a cgo library with
  bitcode, and the C++ runtime libraries, which the Rust code does not use
  (see `release/native/BUILD.bazel`).
- `cargo xtask bindings node-addon-check` reads each addon with the
  toolchain's `llvm-nm` and `llvm-readobj`: what it exports, imports and
  links, and that each runtime component that its
  `THIRD_PARTY_NOTICES.txt` lists matches the symbols it defines. On GNU
  Linux it also builds `//bazel:glibc_objects` and fails when the addon
  holds a glibc object whose source has no linking exception, or other
  glibc objects than the recorded ones. It also fails when the addon has
  no symbol table, or when the toolchain's startup object folder or glibc
  library search folder holds a static file that the check does not read.
  The rules are in the doc comments of `crates/xtask/src/bindings/npm.rs`
  and `crates/xtask/src/bindings/glibc.rs`.
- `cargo xtask bindings finish-wheel` adds the target's third-party license
  texts and notices from the native notice catalog to the wheel and writes
  core metadata 2.4 with `License-Expression` and one `License-File` per
  license file.
- `cargo xtask bindings go-layout` writes the `rustleaks-go` repository. The
  main module comes from `bindings/go/`, with the user guide as its README
  and `example_test.go` for pkg.go.dev. Each platform has a module under
  `lib/` with the library, `LICENSE`, `NOTICE` and a
  `THIRD_PARTY_NOTICES.txt` of only what that library holds. `go-proxy` writes a file-based Go module
  proxy of the nine modules and their `go.sum` lines in `hashes.txt`.
- `cargo xtask bindings npm-packages` writes the eight platform packages
  from `release/node/templates/` and the eight addons, takes the root
  package from `//release/node:root_package`, and packs all nine with the
  npm of the pinned Node 24, offline and with scripts off, twice, and
  requires identical bytes. Each tarball must hold exactly its allowed
  files, and no package may have an install script.
- The `checksums` job writes `SHA256SUMS` of the whole
  `rustleaks-bindings-<version>-packages` artifact.
  `files/rustleaks-bindings-<version>.SHA256SUMS` lists the 25 files that
  users get: the 8 wheels, the 8 Go libraries and the 9 npm tarballs. With
  `attest`, the job attests each of those files with
  `actions/attest-build-provenance`, and attests `SHA256SUMS` last, so that
  it covers the bundle. It is the only job of the workflow with
  `id-token: write` and `attestations: write`, and it checks out no code
  and runs no Bazel or Cargo build.
- Each native lane then runs `cargo xtask bindings dry-run`. It builds and
  runs a Go program from the proxy, also vendored and with no module proxy,
  and checks the `go.sum` lines and that the vendored archive matches its
  notices. It checks the PyPI upload form with `release/python/upload.py
  check`, installs the wheel into new virtual environments of each
  supported CPython with `pip --no-index`, and checks the library against
  its wheel tag. On Linux and macOS it reads the Go archive, the musl Go
  program and the wheel's library with the toolchain's `llvm-nm` and
  `llvm-readobj`, which it builds with Bazel, and no host binary tool. On
  GNU Linux it checks the glibc objects of the wheel's library as
  `node-addon-check` does for the addon.
- Each native lane runs `//release/node:consumer_test` on Node 24 and 26. A
  registry on 127.0.0.1 serves the nine tarballs, and the npm of each Node
  line installs `rustleaks@VERSION` from it with `--ignore-scripts`. npm
  must download only the root package and this system's platform package.
  CommonJS, ES module and TypeScript programs run against it, with the
  TypeScript versions of `consumer_tools` in `release/node/BUILD.bazel`, and
  installs without the platform package must fail with `packageMissing`.
  The test is not in `//:test`, because it needs the tarballs of all eight
  lanes.

To run the npm steps on one host, with this host's addon and placeholder
addons for the targets that it cannot build, run
`cargo xtask bindings npm-local WORK [LIBRARIES]` with a new absolute
folder `WORK`. `LIBRARIES` may hold more addons, one folder per Go platform
name with `rustleaks_node.node`. The placeholders are never published.

The wheel platform tags are `manylinux_2_28` on glibc (the hermetic
toolchain's glibc floor), `musllinux_1_2` on musl, `macosx_14_0` on macOS
(the toolchain's deployment target), `win_amd64` and `win_arm64`.

### License expression

The license expression of the wheels, in `pyproject.toml` and
`LIBRARY_LICENSE` in `crates/xtask/src/bindings/wheel.rs`, is
`MIT AND BSD-3-Clause AND Apache-2.0 AND Apache-2.0 WITH LLVM-exception`:
`rustleaks-core` is `MIT AND BSD-3-Clause AND Apache-2.0`, every other
linked crate offers MIT, and the Rust standard library and the hermetic
toolchain link LLVM runtime code under `Apache-2.0 WITH LLVM-exception`.
`finish-wheel` fails when the two differ. Review the expression when the
library's dependencies change.

The expression names the licenses of the project and of the Rust code and
LLVM runtime that every wheel links. It does not list every term of every
component. The runtime components that the notice catalog lists without an
SPDX expression keep their terms in the wheel's `licenses/` tree, which
`License-File` names. These are the glibc nonshared support on GNU, the
Microsoft C runtime on Windows, and the standard library's bundled
attributions. The
npm platform packages use the same expression in `package.json`. The root
package holds only JavaScript and declarations and is `MIT`. The `.deb` and
`.rpm` packages use `MIT`.

## Publish workflows

Each publish workflow runs only by dispatch from `main`, builds nothing and
publishes the files that the dry run kept. Before any job uses a
credential, it requires that:

- the candidate is the clean current `main` commit and names the version;
- the dry run passed for that commit, and its kept files match their
  checksums and attestations;
- for the binding packages, the GitHub release `vVERSION` is published, is
  a pre-release exactly when the version has a pre-release suffix, holds
  `rustleaks-VERSION-corresponding-source.tar.gz`, and its tag names the
  candidate; and
- the packages artifact holds only the files that its `SHA256SUMS` lists,
  and the attestation of `SHA256SUMS` names `bindings.yml`, the candidate,
  `refs/heads/main` and a hosted runner, as `release.yml` requires.

Every job of these workflows, of `release.yml` and of the release dry run
starts with an inline check, before any checkout or local action, that the
run started on `main` and that the candidate is the run's own commit. So
the code that a job checks out and runs is the code of the workflow that
was dispatched. The first job then checks the candidate, the dry run and
the release with the local action `.github/actions/check-release`, and
every other job needs that job. A job that holds a credential and follows
that job checks the release again before it checks out any code.

Each job that holds a credential runs in the protected `release`
environment, so it waits for its own approval. A publish job that follows a
separate check job checks the release again after its approval and when it
runs again. The jobs that hold the packaging App key check out no
Rustleaks code, and the jobs that hold an npm identity token check out only
`release/node/dist_tag.sh`. None of them runs the setup action, so no build
code shares the runner with the credential. The unit test `repository_workflows_follow_the_policy` of
`//crates/xtask:xtask_unit_test` checks these rules in the workflow files;
see `crates/xtask/src/workflows.rs`.

| Workflow | Credential | What it adds |
| --- | --- | --- |
| `publish.yml` | crates.io trusted publishing | The current package must be byte-identical to the one the dry run kept |
| `release.yml` | `contents: write` | Checks every bundle again, creates the release with 69 assets, then checks each target's public assets and runs the published CLI on its native runner |
| `packages.yml` | Packaging App token for `homebrew-tap` and `scoop-bucket` | Writes the formula and manifest from attested archives, installs them, and pushes only on top of the commits that `check-channels` checked |
| `publish-go.yml` | Packaging App token for `rustleaks-go` | Refuses a version that has a tag, pushes the commit and all tags in one atomic push, then compares the Go checksum database with the dry run's hashes |
| `publish-python.yml` | PyPI trusted publishing | Signs a PEP 740 attestation of each wheel and checks it before the first upload, then checks each file's SHA-256 and provenance on PyPI |
| `publish-node.yml` | npm trusted publishing | Publishes the platform packages, checks them on the registry, then publishes the root package and checks all nine with `release/node/verify_public.sh` |

`release/node/verify_public.sh` reads each package document, never a version
URL, and requires the tested integrity and install fields, the dist-tag, npm
provenance from `publish-node.yml` on `refs/heads/main` whose subject is the
tested tarball, and the tested bytes at the public tarball URL. Its header
comment has the deadline and retry rules.
