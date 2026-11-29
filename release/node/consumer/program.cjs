"use strict";

// A CommonJS program that the npm consumer test runs from a project that
// installed rustleaks. It scans one synthetic AWS access key and fails
// unless the engine reports it.

const { createEngine } = require("rustleaks");

async function main() {
  const engine = await createEngine();
  try {
    // The key is built at run time so the repository self-scan does not
    // report this file.
    const input = 'string AWSToken = "AKIA' + 'LALEMEL33243OLIB";\n';
    const result = await engine.scanText(input);
    const finding = result.findings.find((candidate) => candidate.ruleId === "aws-access-token");
    if (!finding) {
      throw new Error(`no aws-access-token finding in ${result.findings.length} findings`);
    }
    console.log(`found ${finding.ruleId} on line ${finding.startLine} with ${engine.rules.length} rules loaded`);
  } finally {
    await engine.close();
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
