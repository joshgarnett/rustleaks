"use strict";

// Exit, in subprocesses: process.exit, an uncaught throw and an unhandled
// rejection, each with an idle engine, running scans and a running build,
// on the main thread and in a Worker; and worker.terminate() mid-scan.
// Node waits for running pool work before it exits, as it does for its own
// crypto and zlib work, and scans that still wait never start.

const assert = require("node:assert/strict");
const test = require("node:test");

const { markerConfig, packageDir, runNode } = require("./support.cjs");

// The program that each case runs, on the main thread or in a Worker. It
// prints "ready" when the state is set up, then ends as the trigger says.
const program = `
const rustleaks = require(process.env.RUSTLEAKS_EXIT_PACKAGE + "/index.js");
const [trigger, state] = process.env.RUSTLEAKS_EXIT_CASE.split(" ");
const config = process.env.RUSTLEAKS_EXIT_CONFIG;
const { isMainThread, parentPort } = require("node:worker_threads");
const ready = () => (isMainThread ? console.log("ready") : parentPort.postMessage("ready"));
const large = "mark-abcd ".repeat(1_000_000);
const end = () => {
  if (trigger === "exit") process.exit(3);
  if (trigger === "throw") throw new Error("planned throw");
  if (trigger === "reject") Promise.reject(new Error("planned rejection"));
};
rustleaks.createEngine({ config, workers: 2, maxInputBytes: Infinity }).then((engine) => {
  if (state === "scans") {
    for (let index = 0; index < 4; index += 1) engine.scanText(large);
  }
  if (state === "build") {
    rustleaks.createEngine();
  }
  ready();
  setImmediate(end);
});
`;

const workerHost = `
const { Worker } = require("node:worker_threads");
const worker = new Worker(process.env.RUSTLEAKS_EXIT_PROGRAM, { eval: true });
worker.on("message", (message) => console.log(message));
worker.on("error", (error) => console.log("worker error: " + error.message));
worker.on("exit", (code) => console.log("worker exit " + code));
`;

const STDERR = {
  exit: /^$/,
  throw: /Error: planned throw/,
  reject: /Error: planned rejection/,
};

for (const thread of ["main", "worker"]) {
  for (const trigger of ["exit", "throw", "reject"]) {
    for (const state of ["idle", "scans", "build"]) {
      test(`${trigger} with ${state === "idle" ? "an idle engine" : `a running ${state === "scans" ? "scan" : "build"}`} on the ${thread} thread`, async () => {
        const child = await runNode(["-e", thread === "main" ? program : workerHost], {
          env: {
            RUSTLEAKS_EXIT_CASE: `${trigger} ${state}`,
            RUSTLEAKS_EXIT_CONFIG: markerConfig,
            RUSTLEAKS_EXIT_PACKAGE: packageDir,
            RUSTLEAKS_EXIT_PROGRAM: program,
          },
        });
        assert.equal(child.signal, null);
        assert.doesNotMatch(child.stderr, /panic|Assertion|FATAL|Segmentation|napi|rustleaks_/i);
        if (thread === "main") {
          assert.equal(child.code, trigger === "exit" ? 3 : 1);
          assert.match(child.stderr, STDERR[trigger]);
          assert.equal(child.stdout, "ready\n");
        } else {
          assert.equal(child.code, 0, child.stderr);
          assert.equal(child.stderr, "");
          // The order of a Worker's messages and its error event is not fixed.
          const lines = child.stdout.trim().split("\n").sort();
          const expected = trigger === "exit" ? ["worker exit 3"] : [`worker error: planned ${trigger === "throw" ? "throw" : "rejection"}`, "worker exit 1"];
          assert.deepEqual(lines, ["ready", ...expected].sort());
        }
      });
    }
  }
}

test("process.exit waits for the running scans to end", async () => {
  // The program times one scan, then starts the same scans again and exits.
  const timed = `
const rustleaks = require(process.env.RUSTLEAKS_EXIT_PACKAGE + "/index.js");
const large = "mark-abcd ".repeat(2_000_000);
rustleaks.createEngine({ config: process.env.RUSTLEAKS_EXIT_CONFIG, workers: 1, maxInputBytes: Infinity }).then(async (engine) => {
  const started = performance.now();
  await engine.scanText(large);
  const ms = performance.now() - started;
  engine.scanText(large);
  engine.scanText(large);
  console.log(JSON.stringify({ ms, origin: performance.timeOrigin + performance.now() }));
  process.exit(5);
});
`;
  const child = await runNode(["-e", timed], {
    env: { RUSTLEAKS_EXIT_CONFIG: markerConfig, RUSTLEAKS_EXIT_PACKAGE: packageDir },
  });
  const ended = Date.now();
  assert.equal(child.code, 5);
  assert.equal(child.stderr, "");
  const { ms, origin } = JSON.parse(child.stdout);
  // The running scan finishes; the waiting one never starts. Half of one
  // scan's time leaves room for a slow start of the measured scan.
  assert.ok(ended - origin >= ms / 2, `exit after ${ended - origin} ms, one scan takes ${ms} ms`);
});

test("worker.terminate() mid-scan ends the Worker, and the main thread scans on", async () => {
  const host = `
const { Worker } = require("node:worker_threads");
const rustleaks = require(process.env.RUSTLEAKS_EXIT_PACKAGE + "/index.js");
const source = \`
  const { parentPort } = require("node:worker_threads");
  const rustleaks = require(process.env.RUSTLEAKS_EXIT_PACKAGE + "/index.js");
  rustleaks.createEngine({ config: process.env.RUSTLEAKS_EXIT_CONFIG, maxInputBytes: Infinity }).then((engine) => {
    for (let index = 0; index < 4; index += 1) engine.scanText("mark-abcd ".repeat(1_000_000));
    parentPort.postMessage("scanning");
  });
\`;
(async () => {
  for (let round = 0; round < 5; round += 1) {
    const worker = new Worker(source, { eval: true });
    await new Promise((resolve, reject) => {
      worker.once("message", resolve);
      worker.once("error", reject);
    });
    console.log("terminate " + (await worker.terminate()));
  }
  const engine = await rustleaks.createEngine({ config: process.env.RUSTLEAKS_EXIT_CONFIG });
  console.log((await engine.scanText("MARK-ABCD")).findings[0].secret);
  await engine.close();
})();
`;
  const child = await runNode(["-e", host], {
    env: { RUSTLEAKS_EXIT_CONFIG: markerConfig, RUSTLEAKS_EXIT_PACKAGE: packageDir },
  });
  assert.equal(child.signal, null);
  assert.equal(child.stderr, "");
  assert.equal(child.code, 0);
  assert.equal(child.stdout, `${"terminate 1\n".repeat(5)}ABCD\n`);
});
