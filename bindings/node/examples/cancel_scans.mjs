// Cancels scans with an AbortSignal: on Ctrl-C, and with a timeout.
//
// Usage: node cancel_scans.mjs
//
// A cancelled scan rejects with ScanCancelledError and a timed-out one with
// ScanTimeoutError. Both are IncompleteScanError and return no findings.

import { createEngine, ScanCancelledError, ScanTimeoutError } from "rustleaks";

await using engine = await createEngine({ maxInputBytes: Infinity });
// Many lines with a rule keyword and no secret: a long scan.
const input = "password = x\n".repeat(2_000_000);

// One controller for every scan of this run, aborted on Ctrl-C.
const controller = new AbortController();
const onInterrupt = () => controller.abort(new Error("interrupted"));
process.once("SIGINT", onInterrupt);
try {
  // Abort after 10 ms, as Ctrl-C would.
  setTimeout(() => controller.abort(new Error("stopped by the example")), 10);
  try {
    await engine.scanText(input, { signal: controller.signal });
    console.log("the scan completed before the abort");
  } catch (error) {
    if (!(error instanceof ScanCancelledError)) throw error;
    console.log(`cancelled: ${/** @type {Error} */ (error.cause).message}`);
  }
  try {
    await engine.scanText(input, { timeoutMs: 10 });
    console.log("the scan completed within the timeout");
  } catch (error) {
    if (!(error instanceof ScanTimeoutError)) throw error;
    console.log(`timed out: ${error.message}`);
  }
} finally {
  process.off("SIGINT", onInterrupt);
}
