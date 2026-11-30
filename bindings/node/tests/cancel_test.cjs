"use strict";

// Cancellation and close: abort and timeout while a scan waits and while it
// runs, a scan that completes first, close with waiting and running scans,
// the abort listeners on a shared signal, a signal with an earlier
// listener that stops the abort event, and one whose aborted or reason
// getter throws. The test addon holds a scan on its worker, so that a scan
// is running, or has finished in the engine, when the test acts on it.

const assert = require("node:assert/strict");
const { getEventListeners } = require("node:events");
const test = require("node:test");
const { setImmediate: tick, setTimeout: sleep } = require("node:timers/promises");

const { load, markerConfig, rejection, testAddonPath } = require("./support.cjs");

const rustleaks = load(undefined, testAddonPath);
const hooks = require(testAddonPath);
const { createEngine } = rustleaks;

// The hold points of the test addon: on the worker, before the scan, and
// after the scan, before its result is packed.
const BEFORE_SCAN = 1;
const AFTER_SCAN = 2;

/**
 * Runs `body` while every scan waits at `point` on its worker, and then
 * lets the scans go on, also when `body` throws. `body` returns the
 * Promises of held scans in an array: awaiting such a Promise itself
 * before the release would wait forever.
 */
async function holding(point, body) {
  hooks.testHold(point);
  try {
    return await body();
  } finally {
    hooks.testRelease();
  }
}

/** Resolves when `count` scans wait at the hold point. */
async function held(count) {
  while (hooks.testHeld() < count) {
    await tick();
  }
}

let engine;
test.before(async () => {
  engine = await createEngine({ config: markerConfig });
});
test.after(() => engine.close());

test("an aborted signal rejects at once with its reason as the cause", async () => {
  const reason = new Error("stop");
  const error = await rejection(engine.scanText("MARK-ABCD", { signal: AbortSignal.abort(reason) }));
  assert.ok(error instanceof rustleaks.ScanCancelledError);
  assert.equal(error.name, "AbortError");
  assert.equal(error.code, "ERR_RUSTLEAKS_CANCELLED");
  assert.equal(error.cause, reason);
  assert.equal(error.termination, "cancelled");
  assert.deepEqual({ ...error.usage }, { decodedBytes: 0, workUnits: 0, findingRecords: 0, findingPayloadBytes: 0, collectedSpans: 0, normalizationBytes: 0 });
});

test("abort while waiting rejects without starting the scan", async () => {
  const single = await createEngine({ config: markerConfig, workers: 1 });
  const controller = new AbortController();
  const running = single.scanText("MARK-ABCD");
  const waiting = rejection(single.scanText("MARK-ABCD", { signal: controller.signal }));
  controller.abort("why");
  const error = await waiting;
  assert.ok(error instanceof rustleaks.ScanCancelledError);
  assert.equal(error.cause, "why");
  assert.match(error.message, /while it waited for a worker/);
  assert.equal(error.usage.workUnits, 0);
  assert.equal((await running).findings.length, 1);
  await single.close();
});

test("abort while running cancels the scan on its worker", async () => {
  const controller = new AbortController();
  const [scan] = await holding(BEFORE_SCAN, async () => {
    const scan = rejection(engine.scanText("MARK-ABCD", { signal: controller.signal }));
    await held(1);
    // The scan runs: it has a worker, and the engine sees the abort.
    controller.abort();
    return [scan];
  });
  const error = await scan;
  assert.ok(error instanceof rustleaks.ScanCancelledError, String(error));
  assert.equal(error.message, "the scan was cancelled");
  assert.ok(error.cause instanceof DOMException && error.cause.name === "AbortError");
  assert.equal(error.termination, "cancelled");
  // The engine checks the flag before it starts and uses nothing.
  assert.deepEqual({ ...error.usage }, { decodedBytes: 0, workUnits: 0, findingRecords: 0, findingPayloadBytes: 0, collectedSpans: 0, normalizationBytes: 0 });
});

test("a timeout while running stops the scan on its worker", async () => {
  const timeoutMs = 1;
  const [scan] = await holding(BEFORE_SCAN, async () => {
    const scan = rejection(engine.scanText("MARK-ABCD", { timeoutMs }));
    await held(1);
    // The deadline passes while the scan has its worker.
    await sleep(timeoutMs + 50);
    return [scan];
  });
  const error = await scan;
  assert.ok(error instanceof rustleaks.ScanTimeoutError, String(error));
  assert.equal(error.name, "TimeoutError");
  assert.equal(error.termination, "timeout");
  assert.equal(error.message, `the scan did not finish within ${timeoutMs} ms`);
  assert.equal(error.usage.workUnits, 0);
});

test("a timeout while waiting rejects without starting the scan", async () => {
  const single = await createEngine({ config: markerConfig, workers: 1 });
  const [running] = await holding(BEFORE_SCAN, async () => {
    const running = single.scanText("MARK-ABCD");
    await held(1);
    const error = await rejection(single.scanText("MARK-EFGH", { timeoutMs: 1 }));
    assert.ok(error instanceof rustleaks.ScanTimeoutError);
    assert.equal(error.message, "the scan did not start within 1 ms");
    assert.equal(error.usage.workUnits, 0);
    return [running];
  });
  assert.equal((await running).findings[0].secret, "ABCD");
  await single.close();
});

test("a scan that completes before the abort or the deadline is seen returns its findings", async () => {
  // Two workers, so both scans start at once whatever the CPU count.
  const pair = await createEngine({ config: markerConfig, workers: 2 });
  const controller = new AbortController();
  const timeoutMs = 1_000;
  const [aborted, late] = await holding(AFTER_SCAN, async () => {
    const aborted = pair.scanText("MARK-ABCD", { signal: controller.signal });
    const late = pair.scanText("MARK-EFGH", { timeoutMs });
    // Both scans have finished in the engine. The abort and the deadline
    // come after its last check, before the results are read.
    await held(2);
    controller.abort();
    await sleep(timeoutMs + 50);
    return [aborted, late];
  });
  assert.equal((await aborted).findings[0].secret, "ABCD");
  assert.equal((await late).findings[0].secret, "EFGH");
  await pair.close();
});

/** A controller whose signal has a listener, added first, that stops the abort event. */
function stoppingController() {
  const controller = new AbortController();
  controller.signal.addEventListener("abort", (event) => event.stopImmediatePropagation());
  return controller;
}

test("an earlier listener that stops the abort event does not keep a waiting scan", async () => {
  const single = await createEngine({ config: markerConfig, workers: 1 });
  const controller = stoppingController();
  let runningSettled = false;
  const running = single.scanText("MARK-ABCD").finally(() => {
    runningSettled = true;
  });
  const waiting = rejection(single.scanText("MARK-ABCD", { signal: controller.signal }));
  controller.abort("why");
  const error = await waiting;
  // The rejection comes from the abort, not from a later dispatch: the
  // running scan can settle only on a later turn of the event loop.
  assert.equal(runningSettled, false);
  assert.ok(error instanceof rustleaks.ScanCancelledError);
  assert.equal(error.cause, "why");
  assert.match(error.message, /while it waited for a worker/);
  assert.equal(error.usage.workUnits, 0);
  assert.equal((await running).findings.length, 1);
  await single.close();
});

test("an earlier listener that stops the abort event does not keep a running scan", async () => {
  const controller = stoppingController();
  const reason = new Error("stop");
  const [scan] = await holding(BEFORE_SCAN, async () => {
    const scan = rejection(engine.scanText("MARK-ABCD", { signal: controller.signal }));
    await held(1);
    controller.abort(reason);
    return [scan];
  });
  const error = await scan;
  assert.ok(error instanceof rustleaks.ScanCancelledError, String(error));
  assert.equal(error.cause, reason);
});

test("a waiting scan whose signal reads aborted when a worker is free does not start", async () => {
  const single = await createEngine({ config: markerConfig, workers: 1 });
  const { signal } = new AbortController();
  const running = single.scanText("MARK-ABCD");
  const waiting = rejection(single.scanText("MARK-ABCD", { signal }));
  // The signal reads aborted, but no abort event reaches the engine.
  Object.defineProperty(signal, "aborted", { value: true });
  Object.defineProperty(signal, "reason", { value: "why" });
  assert.equal((await running).findings.length, 1);
  const error = await waiting;
  assert.ok(error instanceof rustleaks.ScanCancelledError);
  assert.equal(error.cause, "why");
  assert.match(error.message, /while it waited for a worker/);
  assert.equal(error.usage.workUnits, 0);
  await single.close();
});

test("a waiting scan whose aborted getter throws at dispatch rejects with the thrown error", async () => {
  const single = await createEngine({ config: markerConfig, workers: 1 });
  const { signal } = new AbortController();
  const running = single.scanText("MARK-ABCD");
  const failing = rejection(single.scanText("MARK-ABCD", { signal }));
  const after = single.scanText("MARK-EFGH");
  const thrown = new Error("getter");
  Object.defineProperty(signal, "aborted", {
    get() {
      throw thrown;
    },
  });
  assert.equal((await running).findings.length, 1);
  assert.equal(await failing, thrown);
  // The next waiting scan still starts, and close does not wait for the
  // rejected one.
  assert.equal((await after).findings[0].secret, "EFGH");
  assert.equal(getEventListeners(signal, "abort").length, 0);
  await single.close();
});

test("a waiting scan whose reason getter throws rejects with the thrown error", async (t) => {
  const thrown = new Error("reason");
  const throwingReason = (signal) =>
    Object.defineProperty(signal, "reason", {
      get() {
        throw thrown;
      },
    });
  await t.test("when a worker is free and the signal reads aborted", async () => {
    const single = await createEngine({ config: markerConfig, workers: 1 });
    const { signal } = new AbortController();
    const running = single.scanText("MARK-ABCD");
    const failing = rejection(single.scanText("MARK-ABCD", { signal }));
    const after = single.scanText("MARK-EFGH");
    // No abort event reaches the engine; the scan sees the signal when a
    // worker is free.
    Object.defineProperty(signal, "aborted", { value: true });
    throwingReason(signal);
    assert.equal((await running).findings.length, 1);
    assert.equal(await failing, thrown);
    assert.equal((await after).findings[0].secret, "EFGH");
    await single.close();
  });
  await t.test("when the abort event arrives", async () => {
    const single = await createEngine({ config: markerConfig, workers: 1 });
    const controller = new AbortController();
    const running = single.scanText("MARK-ABCD");
    const failing = rejection(single.scanText("MARK-ABCD", { signal: throwingReason(controller.signal) }));
    const after = single.scanText("MARK-EFGH");
    controller.abort();
    assert.equal(await failing, thrown);
    assert.equal((await running).findings.length, 1);
    assert.equal((await after).findings[0].secret, "EFGH");
    await single.close();
  });
});

test("abort listeners on a shared signal return to their count on every path", async () => {
  const single = await createEngine({ config: markerConfig, workers: 1, maxInputBytes: 16 });
  const controller = new AbortController();
  const { signal } = controller;
  const own = () => undefined;
  signal.addEventListener("abort", own);
  const start = getEventListeners(signal, "abort").length;
  const settled = [
    single.scanText("MARK-ABCD", { signal }),
    single.scanText("MARK-EFGH", { signal }),
    single.scanBytes(Buffer.from("MARK-IJKL"), { signal, timeoutMs: 600_000 }),
  ];
  // Rejected before admission: no listener is added.
  const tooLarge = rejection(single.scanText("x".repeat(17), { signal }));
  assert.equal(getEventListeners(signal, "abort").length, start + 3);
  await Promise.all(settled);
  assert.ok((await tooLarge) instanceof rustleaks.InputTooLargeError);
  assert.equal(getEventListeners(signal, "abort").length, start);
  // A waiting scan that times out, one that close rejects, and a running
  // scan that close waits for.
  const [running, closing] = await holding(BEFORE_SCAN, async () => {
    const running = single.scanText("MARK-ABCD", { signal });
    await held(1);
    const timedOut = await rejection(single.scanText("x", { signal, timeoutMs: 1 }));
    assert.ok(timedOut instanceof rustleaks.ScanTimeoutError);
    const closedOut = rejection(single.scanText("x", { signal }));
    const closing = single.close();
    assert.ok((await closedOut) instanceof rustleaks.ClosedError);
    assert.equal(getEventListeners(signal, "abort").length, start + 1);
    return [running, closing];
  });
  await running;
  await closing;
  assert.equal(getEventListeners(signal, "abort").length, start);
  signal.removeEventListener("abort", own);
});

test("close rejects waiting scans, waits for running ones and can be called again", async () => {
  const single = await createEngine({ config: markerConfig, workers: 1 });
  const events = [];
  const [running, closing] = await holding(BEFORE_SCAN, async () => {
    const running = single.scanText("MARK-ABCD").then(() => events.push("running scan"));
    await held(1);
    const waiting = rejection(single.scanText("MARK-EFGH"));
    const closing = single.close().then(() => events.push("close"));
    assert.equal(single.closed, true);
    assert.equal(single.close(), single.close());
    const error = await waiting;
    assert.ok(error instanceof rustleaks.ClosedError);
    assert.equal(error.code, "ERR_RUSTLEAKS_CLOSED");
    // close waits for the running scan, which waits on its worker.
    assert.deepEqual(events, []);
    return [running, closing];
  });
  await Promise.all([running, closing]);
  assert.deepEqual(events, ["running scan", "close"]);
  assert.ok((await rejection(single.scanText("x"))) instanceof rustleaks.ClosedError);
  assert.ok((await rejection(single.scanBytes(new Uint8Array(1)))) instanceof rustleaks.ClosedError);
  await single.close();
  assert.equal(await single[Symbol.asyncDispose](), undefined);
});

test("close of an idle engine resolves", async () => {
  const idle = await createEngine({ config: markerConfig });
  await idle.close();
  assert.equal(idle.closed, true);
});
