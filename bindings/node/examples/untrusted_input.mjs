// Scans content that other people write, such as uploads or messages.
//
// Usage: node untrusted_input.mjs PATH
//        node untrusted_input.mjs - < PATH
//
// Anyone who writes the content can hide a secret with a rustleaks:allow
// comment, so allow comments are off. The program reads at most one byte
// more than the input limit, so a huge input is never held in memory. The
// timeout bounds how long a scan takes. The budget bounds the finding
// records and the total length of their text, so input full of
// secret-shaped text cannot make a huge result. A scan that stops is never
// treated as clean.
//
// It exits with 1 when it finds a secret, 0 when the whole input was
// scanned and holds none, 2 when it cannot read the input or the input is
// too long, and 3 when the scan stopped early.

import { open } from "node:fs/promises";

import { BudgetExceededError, createEngine, IncompleteScanError, InputTooLargeError } from "rustleaks";

// The longest input to accept, in bytes.
const MAX_INPUT_BYTES = 1_000_000;

/**
 * Reads at most `limit` bytes of a file, or of standard input for "-", so
 * that a huge input is never held in memory.
 */
async function readAtMost(source, limit) {
  if (source === "-") {
    const chunks = [];
    let length = 0;
    for await (const chunk of process.stdin) {
      chunks.push(chunk);
      length += chunk.length;
      if (length >= limit) {
        break;
      }
    }
    return Buffer.concat(chunks).subarray(0, limit);
  }
  const file = await open(source, "r");
  try {
    const data = Buffer.alloc(limit);
    let length = 0;
    while (length < limit) {
      const { bytesRead } = await file.read(data, length, limit - length);
      if (bytesRead === 0) {
        break;
      }
      length += bytesRead;
    }
    return data.subarray(0, length);
  } finally {
    await file.close();
  }
}

async function main(args) {
  if (args.length !== 1) {
    console.error("usage: node untrusted_input.mjs PATH, or - for standard input");
    return 2;
  }
  let data;
  try {
    // One byte more than the limit, so that a longer input is rejected.
    data = await readAtMost(args[0], MAX_INPUT_BYTES + 1);
  } catch (error) {
    console.error(`cannot read ${args[0]}: ${error.message}`);
    return 2;
  }
  await using engine = await createEngine({
    allowComments: false,
    maxInputBytes: MAX_INPUT_BYTES,
    // These limits stop a scan that would report too much. They do not bound time.
    budget: { findingRecords: 1_000, findingPayloadBytes: 1_000_000 },
  });
  let result;
  try {
    // The timeout covers the wait for a worker and the scan.
    result = await engine.scanBytes(data, { timeoutMs: 5_000 });
  } catch (error) {
    if (error instanceof InputTooLargeError) {
      console.error(`rejected: the input is longer than ${error.limit} bytes`);
      return 2;
    }
    if (error instanceof BudgetExceededError) {
      console.error(`incomplete: the ${error.budget} budget ran out`);
      return 3;
    }
    if (error instanceof IncompleteScanError) {
      // ScanTimeoutError, or ScanCancelledError with a signal.
      console.error(`incomplete: ${error.termination}`);
      return 3;
    }
    throw error;
  }
  for (const finding of result.findings) {
    console.log(`line ${finding.startLine}: ${finding.ruleId}`);
  }
  // What the scan used, in the units of the budget, to tune the limits.
  console.error(`finding records used: ${result.usage.findingRecords}`);
  return result.findings.length > 0 ? 1 : 0;
}

process.exitCode = await main(process.argv.slice(2));
