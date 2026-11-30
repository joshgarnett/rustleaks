# Security policy

This page is for people who want to report a security problem in Rustleaks,
or who want to know what Rustleaks protects.

## Supported versions

Security fixes go to two release lines:

- the latest stable line, as a patch release, such as 0.2.1 while 0.2 is
  the latest stable line;
- the newest pre-release line, as its next pre-release.

Older lines, earlier pre-releases and source snapshots get no fixes, unless
a release advisory says otherwise. The Go, Python and npm packages get fixes
in the releases of the lines that publish them.

## Reporting

Do not put real credentials, exploit payloads or details of an unfixed problem
in a public issue. Use [GitHub private vulnerability
reporting](https://github.com/joshgarnett/rustleaks/security/advisories/new).

Maintainers should acknowledge a private report within three business days,
give a first assessment within seven business days, agree on disclosure with
the reporter, and not publish details before a fix or the agreed disclosure
date.

## What Rustleaks protects

- The library keeps input bytes as they are and returns errors for bad
  configuration.
- Scans can be stopped and given limits. A stop happens between steps, not
  at once, and running out of memory can still end the process. See
  [Resource limits](docs/user/resource-limits.md).
- Detection runs in safe Rust. The native interface crate, `rustleaks-ffi`,
  is the only owned crate that allows unsafe Rust. It serves the Go and
  Python bindings and the Node addon. Its code and all three bindings are
  reviewed as one boundary. Some dependencies also use unsafe Rust; see
  [Dependencies](docs/dev/dependencies.md#unsafe-code-in-dependencies).

Findings and reports hold secrets:

- Unredacted reports and serialized core findings can expose matched
  secrets and source text. CLI `--redact` masks the matched secret in
  output; it does not remove the fields or scrub every possible secret.
  See [Redaction](docs/user/reports.md#redaction) and
  [Report files](docs/user/reports.md#report-files).
- `Debug` output of findings, baselines and fragments leaves out their bytes.
- In the Go, Python and Node.js packages, the printed and logged forms of a
  finding leave out the secret, the match and the line. So do the JSON forms
  in Go and Node.js. See the guides for
  [Go](bindings/go/README.md#safe-logging),
  [Python](bindings/python/README.md#logging-findings-safely) and
  [Node.js](bindings/node/README.md#logging-findings-safely).
- Rustleaks does not clear secret bytes from memory after use.
- A redacted report can still hold other text from the scanned files, such as
  file names and commit messages.

## For maintainers

The threat boundaries, the security checks and the response procedure are in
the [threat model](docs/dev/threat-model.md), [Security
checks](docs/dev/security-checks.md) and [Incident
response](docs/dev/incident-response.md).
