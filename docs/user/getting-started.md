# Getting started

This guide is for people who want to run the `rustleaks` command. If you want
to call the scanner from Rust code, read [Using rustleaks-core](library.md).

These guides describe the current source. Features listed under Unreleased in
the [changelog](../../CHANGELOG.md) are not in a release yet. To use them now,
[build from source](#build-from-source).

## What Rustleaks is

Rustleaks finds secrets, such as API keys and passwords, in files, Git history
and standard input. It also reads configuration files written for Gitleaks.
See [Moving from Gitleaks](moving-from-gitleaks.md).

## Install

Every install method below installs the same program as the
[release archives](#from-a-github-release). Homebrew and Scoop check its
SHA-256 checksum.

### With Homebrew

On macOS and Linux:

```sh
brew install joshgarnett/tap/rustleaks
```

The formula installs the macOS Intel, macOS Apple silicon, Linux x86_64 or
Linux ARM64 archive. On Linux it installs the glibc build, which needs glibc
2.28 or later. Run `brew upgrade rustleaks` to get a newer release.

### With Scoop

On Windows x86_64 and ARM64:

```powershell
scoop bucket add rustleaks https://github.com/joshgarnett/scoop-bucket
scoop install rustleaks/rustleaks
```

Run `scoop update rustleaks` to get a newer release.

Homebrew and Scoop install stable releases only. A pre-release, such as
0.3.0-alpha.2, is not added to the tap or the bucket. Install a pre-release
from its `.deb` or `.rpm` package or its release archive, as below.

### With a .deb or .rpm package

For Linux x86_64 and ARM64 with glibc 2.28 or later, such as Debian 10,
Ubuntu 20.04 and Red Hat Enterprise Linux 8 or newer, each release has a
Debian and an RPM package next to the glibc archive. They install
`/usr/bin/rustleaks` and put `README.md`, `LICENSE`, `NOTICE` and the
`licenses` folder in `/usr/share/doc/rustleaks`.

```sh
VERSION=0.3.0-alpha.2
TARGET=x86_64-unknown-linux-gnu
STEM="rustleaks-${VERSION}-${TARGET}"
gh release download "v${VERSION}" --repo joshgarnett/rustleaks \
  --pattern "${STEM}.deb" \
  --pattern "${STEM}.attestation.jsonl"
gh attestation verify "${STEM}.deb" --repo joshgarnett/rustleaks \
  --bundle "${STEM}.attestation.jsonl"
sudo apt install "./${STEM}.deb"
```

For the RPM package, download `${STEM}.rpm` instead and run
`sudo dnf install "./${STEM}.rpm"`. There is no package repository: to
upgrade, install the package of a newer release the same way. The package
version of a pre-release uses `~` in place of `-`, for example
`0.3.0~rc.1`, so that it sorts before `0.3.0`.

### From a GitHub release

Each release on the
[releases page](https://github.com/joshgarnett/rustleaks/releases) has one
archive for each supported target.

| Target | Archive |
| --- | --- |
| Linux x86_64 (glibc) | `rustleaks-VERSION-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 (glibc) | `rustleaks-VERSION-aarch64-unknown-linux-gnu.tar.gz` |
| Linux x86_64 (musl) | `rustleaks-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64 (musl) | `rustleaks-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS Intel | `rustleaks-VERSION-x86_64-apple-darwin.tar.gz` |
| macOS Apple silicon | `rustleaks-VERSION-aarch64-apple-darwin.tar.gz` |
| Windows x86_64 | `rustleaks-VERSION-x86_64-pc-windows-msvc.tar.gz` |
| Windows ARM64 | `rustleaks-VERSION-aarch64-pc-windows-msvc.tar.gz` |

`VERSION` is the release version without the leading `v`, for example
`0.3.0-alpha.2`. The release tag is `vVERSION`.

Each archive contains one folder named like the archive, without `.tar.gz`.
The folder holds the `rustleaks` program (`rustleaks.exe` on Windows),
`README.md`, `LICENSE`, `NOTICE` and a `licenses` folder.

Next to each archive, the release has a `.SHA256SUMS` file with the
checksums and an `.attestation.jsonl` file with the GitHub attestation
bundle. The other release files are listed in [Other release
files](#other-release-files).

This example installs the Linux x86_64 build with the GitHub CLI:

```sh
VERSION=0.3.0-alpha.2
TARGET=x86_64-unknown-linux-gnu
STEM="rustleaks-${VERSION}-${TARGET}"
gh release download "v${VERSION}" --repo joshgarnett/rustleaks \
  --pattern "${STEM}.tar.gz" \
  --pattern "${STEM}.SHA256SUMS" \
  --pattern "${STEM}.attestation.jsonl"
sha256sum --check --ignore-missing "${STEM}.SHA256SUMS"
gh attestation verify "${STEM}.tar.gz" --repo joshgarnett/rustleaks \
  --bundle "${STEM}.attestation.jsonl"
tar -xzf "${STEM}.tar.gz"
"./${STEM}/rustleaks" version
```

On macOS, use `shasum -a 256 --check --ignore-missing` instead of `sha256sum`.
On Windows, run `Get-FileHash -Algorithm SHA256 FILE` in PowerShell and
compare the hash with the line for the archive in the `.SHA256SUMS` file.
`tar -xzf` also works on Windows 10 and later.

Move the program to a folder on your `PATH` if you want to run it as
`rustleaks`.

The `rustleaks` command is not published on crates.io. Only the
`rustleaks-core` library is published there.

#### Other release files

Next to each archive, the release also has these files with the same name
start:

- `.cdx.json`, a CycloneDX SBOM;
- `.provenance.json`, `.manifest.json` and `.reproducibility.json`, which
  describe how the archive was built; and
- `.source-relink.json`, `.deb` and `.rpm`, for the Linux glibc targets
  only.

The release also has one `rustleaks-VERSION-corresponding-source.tar.gz`
archive with source material for the Linux glibc builds, and the two files
of the next section.

#### Checking the Go, Python and Node.js package files

Releases after 0.3.0-alpha.1 also have
`rustleaks-bindings-VERSION.SHA256SUMS`, with the checksums of the eight
Python wheels and of the eight native libraries in the Go modules, and
`rustleaks-bindings-VERSION.attestation.jsonl`, the GitHub attestation
bundle that names each of those files. From the first release with the npm
packages, both also cover the nine npm tarballs. The attestation says which workflow
and commit of this repository built the file.

To check a wheel or a library that pip or Go downloaded, run
`gh attestation verify` on the file. This example checks a Linux x86_64
wheel and the Go library of the same platform from the Go module cache:

```sh
# The release version and its Python form, for example:
VERSION=1.2.3-beta.1
PYTHON_VERSION=1.2.3b1
gh attestation verify "rustleaks-${PYTHON_VERSION}-py3-none-manylinux_2_28_x86_64.whl" \
  --repo joshgarnett/rustleaks \
  --signer-workflow joshgarnett/rustleaks/.github/workflows/bindings.yml
gh attestation verify \
  "$(go env GOMODCACHE)/github.com/joshgarnett/rustleaks-go/lib/linux-amd64@v${VERSION}/native/librustleaks_ffi.a" \
  --repo joshgarnett/rustleaks \
  --signer-workflow joshgarnett/rustleaks/.github/workflows/bindings.yml
```

`gh attestation verify` finds the attestation online by the file's SHA-256.
A wheel's digest can have several GitHub attestations, such as the PyPI
publish attestation; `--signer-workflow` with `bindings.yml` selects the
build provenance attestation.
To check without that lookup, download the bundle from the release and add
`--bundle rustleaks-bindings-VERSION.attestation.jsonl`. On Windows, the Go
module holds the library as `rustleaks_ffi.dll.gz`; check that file.

Wheels on PyPI also carry a PEP 740 attestation, which says that the
`publish-python.yml` workflow of this repository uploaded them. To check it,
install [`pypi-attestations`](https://pypi.org/project/pypi-attestations/)
and run:

```sh
pypi-attestations verify pypi --repository https://github.com/joshgarnett/rustleaks \
  "pypi:rustleaks-${PYTHON_VERSION}-py3-none-manylinux_2_28_x86_64.whl"
```

pip does not check either attestation when it installs a wheel.

Releases with the npm packages also list the nine npm tarballs in
`rustleaks-bindings-VERSION.SHA256SUMS`, by the file names that `npm pack`
gives them, such as `rustleaks-binding-linux-x64-gnu-VERSION.tgz`. The
registry serves the same bytes, so you can check a tarball that you
download with `npm pack`:

```sh
npm pack "@rustleaks/binding-linux-x64-gnu@${VERSION}"
gh attestation verify "rustleaks-binding-linux-x64-gnu-${VERSION}.tgz" \
  --repo joshgarnett/rustleaks \
  --signer-workflow joshgarnett/rustleaks/.github/workflows/bindings.yml
```

npm also shows the provenance of each package, which says that
`publish-node.yml` of this repository published it. npm does not check the
GitHub attestation when it installs a package.

### Build from source

Building from source needs [Bazelisk](https://github.com/bazelbuild/bazelisk)
and Git. Bazelisk downloads the Bazel version that the repository selects.

```sh
git clone https://github.com/joshgarnett/rustleaks.git
cd rustleaks
bazelisk build -c opt //crates/rustleaks-cli:rustleaks
./bazel-bin/crates/rustleaks-cli/rustleaks version
```

`-c opt` builds an optimized program. Without it, Bazel builds a slower
debug build. Contributors should read [CONTRIBUTING.md](../../CONTRIBUTING.md)
for the full tool setup.

### Git

The `git` command runs the `git` program that it finds on your `PATH`.
Install Git before you scan a repository. The `dir` and `stdin` commands do
not need Git.

## First scans

Rustleaks has three scan commands.

| Command | What it scans |
| --- | --- |
| `rustleaks dir [path]` | A folder or a single file. `file` and `directory` are other names for `dir`. |
| `rustleaks git [repo]` | The history of a Git repository, or its staged or unstaged changes. |
| `rustleaks stdin` | Bytes read from standard input. |

The path defaults to the current folder.

Scan the files in the current folder:

```sh
rustleaks dir .
```

Scan every commit in the current repository:

```sh
rustleaks git .
```

Scan the output of another command:

```sh
cat app.log | rustleaks stdin
```

All three commands use every [built-in rule](built-in-rules.md) unless you
give a configuration. See [Configuration](configuration.md).

## Reading the output

A scan prints a banner, log lines and a summary on standard error. Add
`--no-banner` to hide the banner. With no findings, the summary looks like
this:

```text
info scanned ~74 bytes (74 bytes) in 7ms
info no leaks found
```

When there are findings, the last line says how many:

```text
warn leaks found: 1
```

Add `-v` (`--verbose`) to print each finding on standard output. This example
also uses `--redact`, which hides the secret value:

```sh
rustleaks dir . --verbose --redact
```

```text
Finding:     REDACTED
Secret:      REDACTED
RuleID:      aws-access-token
Entropy:     3.246439
File:        app.txt
Line:        2
Fingerprint: app.txt:aws-access-token:2
```

Without `--redact`, the `Finding` and `Secret` lines show the matched text.
Git findings also show the commit, author, email, date and, when Rustleaks
can build one, a link to the line. To hide only part of each secret, see
[`--redact`](cli-reference.md#reports-and-output).

To save findings in a file, add `--report-path` and a format:

```sh
rustleaks dir . --report-path findings.json
rustleaks dir . --report-format sarif --report-path -
```

`-` writes the report to standard output. See [Reports](reports.md) for all
formats and fields.

## Exit codes

A scan exits with 0 when it finds nothing and with 1 when it finds secrets.
It also exits with 1 when it fails. See [Exit codes](cli-reference.md#exit-codes)
for every code and for how to tell findings and errors apart.

## Getting help

`rustleaks help` lists the commands, the flags, the configuration order and
the exit codes. `rustleaks help git` shows the flags and examples for one
command. `rustleaks completion bash` prints a shell completion script. See
the [command reference](cli-reference.md) for every command and flag.

## Next steps

- [Command reference](cli-reference.md): every command, flag, environment
  variable and exit code.
- [Configuration](configuration.md): rules, allowlists, ignore files and
  baselines.
- [Reports](reports.md): JSON, CSV, JUnit, SARIF and template reports.
- [Using Rustleaks in CI](ci.md): GitHub Actions and pre-commit hooks.
- [Built-in rules](built-in-rules.md): which rules a scan uses.
- [Complete scanning](complete-scanning.md): scans that must cover their selected inputs
  or fail.
- [Resource limits](resource-limits.md): built-in limits and what happens when
  a scan reaches one.
- [Moving from Gitleaks](moving-from-gitleaks.md): what keeps working and
  which names to use if you move from Gitleaks.
- [Using rustleaks-core](library.md): the Rust library.
