# Configurations for tests

These configurations are written for Rustleaks tests. They are not recorded
from Gitleaks.

## `simple.toml`

A copy of
[`../fixtures/upstream/testdata/config/simple.toml`](../fixtures/upstream/testdata/config/simple.toml),
which comes from Gitleaks at commit
`b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b` (MIT, see
[`NOTICE`](../../NOTICE)). The copied file has two `[[rules]]` entries with
the ID `google`, so Rustleaks rejects it with a duplicate rule ID error.
Gitleaks keeps the last of them, so its first rule, "Google API key", never
runs there. This copy leaves out that rule and adds a comment at the top.
Its other rules are the same, so the rules that take effect match those of
the copied file in Gitleaks.

Tests that need the rules of `simple.toml` load this copy:

- the Git and source corpus cases with `config_fixture = "simple.toml"`
  (`//crates/rustleaks-sources:git_corpus_test` and
  `//crates/rustleaks-sources:source_corpus_test`);
- the extension tests in `//crates/rustleaks-core:config_test`, which give
  the copied `valid/extend_rule_override_*` fixtures this copy as their
  base.

Keep the copied fixture byte for byte; change this copy instead.
