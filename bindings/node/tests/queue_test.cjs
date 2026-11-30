"use strict";

// Waiting and limits: scans beyond the worker count wait in order,
// maxQueuedBytes bounds the waiting byte copies, the worker count follows
// the thread pool size, and scans share Node's pool with other work.
//
// A scan that the engine started holds its worker until its completion
// callback runs, and that callback cannot run while a test runs
// synchronously. So the tests fill the workers by starting scans, then
// submit more in the same synchronous step.

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { load, markerConfig, packageDir, rejection, runNode } = require("./support.cjs");

const rustleaks = load();
const { createEngine } = rustleaks;

/**
 * Runs `count` jobs of about `ms` milliseconds each on Node's thread pool,
 * so that the pool is busy. Resolves when they have all ended.
 */
function fillPool(count, ms) {
  const started = performance.now();
  crypto.pbkdf2Sync("x", "y", 20_000, 32, "sha256");
  const perIteration = (performance.now() - started) / 20_000;
  const iterations = Math.max(20_000, Math.ceil(ms / perIteration));
  return Promise.all(
    Array.from(
      { length: count },
      () =>
        /** @type {Promise<void>} */ (
          new Promise((resolve, reject) => crypto.pbkdf2("x", "y", iterations, 32, "sha256", (error) => (error ? reject(error) : resolve())))
        ),
    ),
  );
}

test("more scans than workers all complete, in order", async () => {
  const engine = await createEngine({ config: markerConfig, workers: 2 });
  const letters = Array.from({ length: 40 }, (_, index) => String.fromCharCode(65 + (index % 26)).repeat(4));
  const order = [];
  const scans = letters.map((letters4, index) =>
    (index % 2 === 0 ? engine.scanText(`MARK-${letters4}`) : engine.scanBytes(Buffer.from(`MARK-${letters4}`))).then((result) => {
      order.push(index);
      return result.findings[0].secret;
    }),
  );
  assert.deepEqual(await Promise.all(scans), letters);
  // One worker at a time per slot: the scans end in the order they started.
  const single = await createEngine({ config: markerConfig, workers: 1 });
  const ended = [];
  await Promise.all(Array.from({ length: 10 }, (_, index) => single.scanText("MARK-ABCD").then(() => ended.push(index))));
  assert.deepEqual(ended, Array.from({ length: 10 }, (_, index) => index));
  await Promise.all([engine.close(), single.close()]);
});

test("maxQueuedBytes bounds the waiting byte inputs: under, at and over", async () => {
  const engine = await createEngine({ config: markerConfig, workers: 1, maxQueuedBytes: 10 });
  const running = engine.scanBytes(new Uint8Array(100));
  // A byte input larger than the bound can start when a worker is free.
  const under = engine.scanBytes(new Uint8Array(4));
  const at = engine.scanBytes(new Uint8Array(6));
  const over = rejection(engine.scanBytes(new Uint8Array(1)));
  // Waiting text is not counted.
  const text = engine.scanText("MARK-ABCD");
  const error = await over;
  assert.ok(error instanceof rustleaks.BusyError);
  assert.match(error.message, /maxQueuedBytes \(10\)/);
  await Promise.all([running, under, at]);
  assert.equal((await text).findings.length, 1);
  // When the waiting copies have started, the bound is free again.
  const again = engine.scanText("x");
  const full = engine.scanBytes(new Uint8Array(10));
  await Promise.all([again, full]);
  await engine.close();
});

test("maxQueuedBytes 0 rejects byte scans while every worker is busy", async () => {
  const engine = await createEngine({ config: markerConfig, workers: 1, maxQueuedBytes: 0 });
  const running = engine.scanText("x");
  assert.ok((await rejection(engine.scanBytes(new Uint8Array(1)))) instanceof rustleaks.BusyError);
  const empty = engine.scanBytes(new Uint8Array(0));
  await Promise.all([running, empty]);
  assert.equal((await engine.scanBytes(new Uint8Array(1))).findings.length, 0);
  await engine.close();
});

test("abort, timeout and close release the waiting bytes", async () => {
  const engine = await createEngine({ config: markerConfig, workers: 1, maxQueuedBytes: 8 });
  // Keep the only worker in the pool's queue while the waiting scans end.
  const pool = fillPool(4, 400);
  const running = engine.scanText("MARK-ABCD");
  const controller = new AbortController();
  const aborted = rejection(engine.scanBytes(new Uint8Array(8), { signal: controller.signal }));
  assert.ok((await rejection(engine.scanBytes(new Uint8Array(1)))) instanceof rustleaks.BusyError);
  controller.abort();
  const abortError = await aborted;
  assert.ok(abortError instanceof rustleaks.ScanCancelledError);
  assert.equal(abortError.usage.workUnits, 0);
  const timedOut = rejection(engine.scanBytes(new Uint8Array(8), { timeoutMs: 1 }));
  assert.ok((await rejection(engine.scanBytes(new Uint8Array(1)))) instanceof rustleaks.BusyError);
  const timeoutError = await timedOut;
  assert.ok(timeoutError instanceof rustleaks.ScanTimeoutError);
  assert.match(timeoutError.message, /did not start within 1 ms/);
  const waiting = engine.scanBytes(new Uint8Array(8));
  const closing = engine.close();
  assert.ok((await rejection(waiting)) instanceof rustleaks.ClosedError);
  assert.equal((await running).findings.length, 1);
  await closing;
  await pool;
});

test("scans wait for pool threads that other work holds, and the wait counts against the timeout", async () => {
  const engine = await createEngine({ config: markerConfig, workers: 4 });
  const pool = fillPool(4, 300);
  const late = rejection(engine.scanText("MARK-ABCD", { timeoutMs: 5 }));
  const patient = engine.scanText("MARK-ABCD", { timeoutMs: 600_000 });
  const plain = engine.scanBytes(Buffer.from("MARK-EFGH"));
  const error = await late;
  assert.ok(error instanceof rustleaks.ScanTimeoutError);
  // The deadline passed in the pool's queue, so the scan never ran.
  assert.equal(error.usage.workUnits, 0);
  assert.equal((await patient).findings[0].secret, "ABCD");
  assert.equal((await plain).findings[0].secret, "EFGH");
  await pool;
  await engine.close();
});

const poolScript = `
const rustleaks = require(process.argv[1] + "/index.js");
const os = require("node:os");
const path = require("node:path");
(async () => {
  const config = process.argv[2];
  const engine = await rustleaks.createEngine({ config });
  const results = await Promise.all(Array.from({ length: engine.workers * 3 }, () => engine.scanText("MARK-ABCD")));
  const out = { workers: engine.workers, cpus: os.availableParallelism(), found: results.every((r) => r.findings.length === 1) };
  const size = Number(process.argv[3]);
  const atPool = await rustleaks.createEngine({ config, workers: Math.min(size, 256) });
  out.atPool = atPool.workers;
  await atPool.close();
  try {
    await rustleaks.createEngine({ config, workers: size + 1 });
  } catch (error) {
    out.over = error.name + ": " + error.message;
  }
  await engine.close();
  console.log(JSON.stringify(out));
})();
`;

test("the pool size is read from UV_THREADPOOL_SIZE as each libuv reads it", () => {
  const { parsePoolSize } = require(path.join(packageDir, "options.js"));
  // [value, size with libuv 1.51, size with libuv 1.52 and later]
  const cases = [
    [undefined, 4, 4],
    ["", 1, 1],
    ["8", 8, 8],
    ["0", 1, 1],
    ["1024", 1024, 1024],
    ["1025", 1024, 1024],
    ["  +7 threads", 7, 7],
    ["\t\n12", 12, 12],
    // atoi of a negative number read as an unsigned int is above 1,024.
    ["-1", 1024, 1024],
    ["-0", 1, 1],
    ["-2147483648", 1024, 1024],
    // Outside the range of int: the smallest pool.
    ["-2147483649", 1, 1],
    ["2147483647", 1024, 1024],
    ["2147483648", 1, 1],
    // 15 bytes fit the buffer of libuv 1.52 with its NUL, and 16 do not.
    [`${"0".repeat(14)}2`, 2, 2],
    [`${"0".repeat(15)}2`, 2, 4],
    [`-${"0".repeat(15)}1`, 1024, 4],
    // Node decodes invalid UTF-8 as U+FFFD, three bytes for one to three
    // bytes of the variable. 16 to 18 UTF-8 bytes may still fit libuv's
    // buffer, so the size is never more than either reading gives.
    [`1${"\uFFFD".repeat(5)}`, 1, 1],
    [`8${"\uFFFD".repeat(5)}`, 8, 4],
    [`1${"\uFFFD".repeat(7)}`, 1, 1],
    [`${"0".repeat(12)}12\uFFFD`, 12, 4],
    // At least 16 bytes even if each U+FFFD was one byte.
    [`1${"\uFFFD".repeat(15)}`, 1, 4],
  ];
  for (const [value, before, after] of cases) {
    assert.equal(parsePoolSize(value, "1.51.0"), before, `${JSON.stringify(value)} with libuv 1.51`);
    for (const uv of ["1.52.0", "1.53.1", "2.0.0"]) {
      assert.equal(parsePoolSize(value, uv), after, `${JSON.stringify(value)} with libuv ${uv}`);
    }
  }
  // libuv before 1.52 has no buffer, so a long value is read whole.
  assert.equal(parsePoolSize(`${"0".repeat(40)}9`, "1.0.0"), 9);
});

test("the worker count follows UV_THREADPOOL_SIZE as libuv reads it", async () => {
  // From libuv 1.52, a value of 16 bytes or more does not fit libuv's
  // buffer, and the pool keeps its default of 4.
  const [major, minor] = process.versions.uv.split(".").map(Number);
  const boundedRead = major > 1 || (major === 1 && minor >= 52);
  for (const [value, size] of /** @type {[string, number][]} */ ([
    ["1", 1],
    ["2", 2],
    ["8", 8],
    ["16", 16],
    ["0", 1],
    ["x", 1],
    [" 3 threads", 3],
    [`${"0".repeat(14)}2`, 2],
    [`${"0".repeat(15)}2`, boundedRead ? 4 : 2],
    // Above what atoi can return: the smallest pool, never more than libuv
    // gives.
    ["2147483648", 1],
  ])) {
    const child = await runNode(["-e", poolScript, packageDir, markerConfig, String(size)], { env: { UV_THREADPOOL_SIZE: value } });
    assert.equal(child.stderr, "", value);
    assert.equal(child.code, 0, value);
    const out = JSON.parse(child.stdout);
    assert.equal(out.workers, Math.min(out.cpus, size, 12), value);
    assert.ok(out.found, value);
    assert.equal(out.atPool, size, value);
    assert.match(out.over, new RegExp(`^RangeError: workers is ${size + 1}, more than ${size}, the size of Node's thread pool`), value);
  }
});
