"use strict";

// Exit, in subprocesses: process.exit, an uncaught throw and an unhandled
// rejection, each with an idle engine, running scans and a running build,
// on the main thread and in a Worker; and worker.terminate() mid-scan.
// Node waits for running pool work before it exits, as it does for its own
// crypto and zlib work, and scans that still wait never start.

const assert = require("node:assert/strict");
const test = require("node:test");

const { markerConfig, packageDir, runNode, testAddonPath } = require("./support.cjs");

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

test("process.exit waits for the running scan to end", async () => {
  // The program uses the test addon. It holds the first scan, of about
  // 20 MB, on the one worker until the scan has started there, lets it go
  // and exits at once, while the second scan still waits. The addon writes
  // a line to stderr when a scan finishes on its worker, after the scan
  // and its packed result, so the line shows that the process waited for
  // the whole scan.
  const program = `
const hooks = require(process.env.RUSTLEAKS_PRELOAD_ADDON);
const rustleaks = require(process.env.RUSTLEAKS_EXIT_PACKAGE + "/index.js");
const large = "mark-abcd ".repeat(2_000_000);
rustleaks.createEngine({ config: process.env.RUSTLEAKS_EXIT_CONFIG, workers: 1, maxInputBytes: Infinity }).then(async (engine) => {
  hooks.testNoteScans(1);
  hooks.testHold(1);
  engine.scanText(large);
  engine.scanText(large);
  while (hooks.testHeld() < 1) await new Promise(setImmediate);
  hooks.testRelease();
  process.exit(5);
});
`;
  const child = await runNode(["-e", program], {
    addon: testAddonPath,
    env: { RUSTLEAKS_EXIT_CONFIG: markerConfig, RUSTLEAKS_EXIT_PACKAGE: packageDir },
  });
  assert.equal(child.code, 5);
  assert.equal(child.stdout, "");
  // The running scan finishes before the process ends; the waiting one never
  // starts.
  assert.equal(child.stderr, "rustleaks test hook: scan finished\n");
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
