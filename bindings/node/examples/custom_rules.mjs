// Adds a rule to the built-in rules, then selects rules by ID.
//
// Usage: node custom_rules.mjs

import assert from "node:assert/strict";

import { ConfigError, createEngine } from "rustleaks";

// useDefault keeps the built-in rules; without it, the rules of the
// configuration replace them.
const config = `
[extend]
useDefault = true

[[rules]]
id = "example-marker"
description = "An example rule"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
`;

{
  await using engine = await createEngine({ config });
  console.log(`${engine.rules.length} rules, with example-marker: ${engine.rules.some((rule) => rule.id === "example-marker")}`);
}

{
  // Only the selected rules report findings.
  await using engine = await createEngine({ config, rules: ["example-marker"] });
  const { findings } = await engine.scanText("token: MARK-ABCD\n");
  assert.deepEqual(
    findings.map((finding) => finding.secret),
    ["ABCD"],
  );
  console.log(`${engine.rules.length} rule: ${findings[0].ruleId} on line ${findings[0].startLine}`);
}

try {
  await createEngine({ config, rules: ["no-such-rule"] });
} catch (error) {
  assert.ok(error instanceof ConfigError);
  console.log(`unknown rule: ${error.kind}`);
}
