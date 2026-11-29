// Logs findings without their secrets.
//
// Usage: node safe_logging.mjs
//
// console.log, util.inspect, JSON.stringify and spread show a finding's
// rule and position, never its secret, match or line. To show part of a
// secret, scan with redaction.

import { createEngine } from "rustleaks";

const config = `
[[rules]]
id = "example-marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
`;

await using engine = await createEngine({ config });
const { findings } = await engine.scanText("token: MARK-ABCD\n", { path: "app.env" });
const [finding] = findings;

// Safe: the rule and the position only.
console.log(finding);
console.log(JSON.stringify(finding));
console.log(`${finding.path}:${finding.startLine} ${finding.ruleId}`);

// Not safe to log: finding.secret, finding.match, finding.line and the byte methods.

// redaction: 100 replaces the secret with REDACTED in secret, match and line.
const [redacted] = (await engine.scanText("token: MARK-ABCD\n", { redaction: 100 })).findings;
console.log(redacted.match);
