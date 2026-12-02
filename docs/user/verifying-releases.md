# Verifying releases

This guide is for people who download Rustleaks from a GitHub release, or
install the Go, Python or Node.js package, and want to check that this
repository built the files.

The checks below use `gh attestation verify`. On a machine where `gh` is
set up for a GitHub Enterprise host, run it with `GH_HOST=github.com`, for
example `GH_HOST=github.com gh attestation verify ...`, so that it looks up
the attestations of this repository on github.com.

## Release archives and Linux packages

Each archive on the
[releases page](https://github.com/joshgarnett/rustleaks/releases) has two
files next to it with the same name start:

- `.SHA256SUMS`, with the SHA-256 checksums of the archive and of other
  files of its target, such as the `.deb` and `.rpm` packages; and
- `.attestation.jsonl`, the GitHub attestation bundle of the archive and,
  for the Linux glibc targets, of the `.deb` and `.rpm` packages.

The checksum shows that a download is complete and matches the list. The
attestation says which workflow and commit of this repository built the
file. [From a GitHub release](getting-started.md#from-a-github-release)
shows how to check both before you install an archive. [With a .deb or .rpm
package](getting-started.md#with-a-deb-or-rpm-package) shows the check for
a package.

## Other release files

Next to each archive, the release also has these files with the same name
start:

- `.cdx.json`, a CycloneDX SBOM;
- `.provenance.json`, `.manifest.json` and `.reproducibility.json`, which
  describe how the archive was built; and
- `.source-relink.json`, `.deb` and `.rpm`, for the Linux glibc targets
  only.

The release also has:

- one `rustleaks-VERSION-corresponding-source.tar.gz` archive with source
  material for the Linux glibc executables, Python wheel libraries and
  Node.js addons;
- `rustleaks-core-VERSION.crate`, the `rustleaks-core` package that
  crates.io serves, with `.files.txt` (the files in it),
  `.reproducibility.txt` (its SHA-256 and the commit it was built from) and
  `.attestation.jsonl` (its GitHub attestation bundle); and
- the two files of the next section.

## Go, Python and Node.js package files

The release has `rustleaks-bindings-VERSION.SHA256SUMS`, with the checksums
of the eight Python wheels, the eight native libraries in the Go modules
and the nine npm tarballs, and `rustleaks-bindings-VERSION.attestation.jsonl`,
the GitHub attestation bundle that names each of those files. The
attestation says which workflow and commit of this repository built the
file. The npm tarballs are listed by the file names that `npm pack` gives
them, such as `rustleaks-binding-linux-x64-gnu-VERSION.tgz`.

### Python wheels and Go libraries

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

### npm tarballs

The registry serves the same bytes as the tarballs in the checksum file, so
you can check a tarball that you download with `npm pack`:

```sh
# The release version, for example:
VERSION=1.2.3-beta.1
npm pack "@rustleaks/binding-linux-x64-gnu@${VERSION}"
gh attestation verify "rustleaks-binding-linux-x64-gnu-${VERSION}.tgz" \
  --repo joshgarnett/rustleaks \
  --signer-workflow joshgarnett/rustleaks/.github/workflows/bindings.yml
```

npm also shows the provenance of each package, which says that
`publish-node.yml` of this repository published it. npm does not check the
GitHub attestation when it installs a package.
