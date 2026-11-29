---
name: rustleaks-security-audit
description: Audit Rustleaks threat boundaries, owned code, dependencies, unsafe inventory, static checks, fuzzing, sensitive findings, and security policy. Use for security reviews, dependency-risk review, hostile-input hardening, or fuzz findings; do not disclose raw findings publicly.
---

# Rustleaks security audit

Read `SECURITY.md`, `docs/dev/threat-model.md`,
`docs/dev/engine-internals.md`, `docs/user/resource-limits.md`,
`docs/dev/dependencies.md`, `docs/dev/security-checks.md`, and
`docs/dev/incident-response.md`. Select the affected threat-model row and
check its implementation, limits, tests, remaining limitations, dependency
boundary and public claims against the current tree.

## Handle sensitive material

Assume findings, crash inputs, reports, Git metadata, paths, and diagnostics
may contain a live credential or private vulnerability detail. Keep raw values
out of issues, commits, chat, and normal logs. Work from a private copy, record
a hash, and reduce it to a synthetic reproducer that does not work as a
credential before adding a test. Do not test a suspected credential by using
it.

Review `rustleaks-ffi` and the Go, Python and Node bindings together, as
[Unsafe code in
rustleaks-ffi](../../../docs/dev/dependencies.md#unsafe-code-in-rustleaks-ffi)
says. A change in the unsafe inventory of a dependency is a reason to review
it. The inventory does not show that the code is safe or that Rustleaks
reaches it. Review each
new source, build script, native link, license, advisory, vet exemption,
feature and target-specific dependency. Accepting an advisory, vet, unsafe
or native exception needs maintainer approval, like the other items under
[Approval boundaries](../../../AGENTS.md#approval-boundaries).

Before keeping an approved cargo-vet exemption, check it against the
[exemption policy](../../../docs/dev/security-checks.md#exemptions), which
lists what each exemption records. An exemption never covers a known concern
that the runtime graph can reach, and never lowers the required criterion.
Run `just security`, which runs `cargo vet --locked`, after changing an exemption.

Use `rustleaks-build-maintenance` for dependency and lockfile mechanics. This
skill owns the risk assessment, exception decision, and security evidence for
those changes.

## Test the boundary

Add deterministic regressions for the actual failure mode and the
structured error, cancellation, budget, path, redaction, or panic policy.
Use synthetic seeds. Run the affected Bazel test or corpus first, then:

```sh
just security
just ci
```

Run `just fuzz-smoke`. Add `just package-check` only when a public API,
default asset, feature, manifest or dependency changes. Follow [Incident
response](../../../docs/dev/incident-response.md) for a suspected live
finding, a compromised dependency or release input, or a fuzz or sanitizer
result that you cannot explain.

For a repository self-scan, follow [Repository
self-scan](../../../docs/dev/security-checks.md#repository-self-scan) and keep
all findings redacted.

Report the threat boundary, the evidence you read, and the exact commands
and results. Then report how you classified each finding, the synthetic
regression test, what changed in dependencies and unsafe code, the limits
and remaining risk, how private material was handled, and PASS or FAIL. An
unresolved required finding or an unexplained exception is FAIL.
