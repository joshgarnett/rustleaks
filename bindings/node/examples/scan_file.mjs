// Scans one file, or standard input, with every built-in rule.
//
// Usage: node scan_file.mjs PATH
//        node scan_file.mjs - < PATH
//
// It prints one line for each finding, without the secret, and exits with 1
// when it finds a secret, 0 when it finds none and 2 when it cannot scan.

import { readFile } from "node:fs/promises";
import { text } from "node:stream/consumers";

import { createEngine, InputTooLargeError } from "rustleaks";

async function main(args) {
  if (args.length !== 1) {
    console.error("usage: node scan_file.mjs PATH, or - for standard input");
    return 2;
  }
  const [path] = args;
  let data;
  try {
    data = path === "-" ? Buffer.from(await text(process.stdin)) : await readFile(path);
  } catch (error) {
    console.error(`cannot read ${path}: ${error.message}`);
    return 2;
  }
  await using engine = await createEngine();
  let findings;
  try {
    ({ findings } = await engine.scanBytes(data, { path: path === "-" ? undefined : path }));
  } catch (error) {
    if (error instanceof InputTooLargeError) {
      console.error(`${path} has ${error.size} bytes, more than ${error.limit}`);
      return 2;
    }
    throw error;
  }
  for (const finding of findings) {
    // These fields hold no secret.
    console.log(`${path}:${finding.startLine}:${finding.startColumn}: ${finding.ruleId}`);
  }
  return findings.length > 0 ? 1 : 0;
}

process.exitCode = await main(process.argv.slice(2));
