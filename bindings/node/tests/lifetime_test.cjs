"use strict";

// Lifetime, with --expose-gc: an engine dropped without close, an engine
// collected while its scan runs, AsyncLocalStorage across waiting scans,
// and a panic in the addon, through the test addon.

const assert = require("node:assert/strict");
const { AsyncLocalStorage } = require("node:async_hooks");
const test = require("node:test");
const { setImmediate: tick } = require("node:timers/promises");

const { load, markerConfig, rejection, testAddonPath } = require("./support.cjs");

const rustleaks = load(undefined, testAddonPath);
const testAddon = require(/** @type {string} */ (testAddonPath));
const { createEngine } = rustleaks;

// The test runs with --expose-gc, which defines gc.
const gc = /** @type {() => void} */ (globalThis.gc);

async function collect(until) {
  for (let round = 0; round < 200 && !until(); round += 1) {
    gc();
    await tick();
  }
}

test("an engine dropped without close is freed, with one warning per package instance", async () => {
  const warnings = [];
  const listener = (warning) => warnings.push(warning);
  process.on("warning", listener);
  try {
    await (async () => {
      const dropped = await createEngine({ config: markerConfig });
      assert.equal((await dropped.scanText("MARK-ABCD")).findings.length, 1);
    })();
    await collect(() => warnings.length > 0);
    assert.equal(warnings.length, 1);
    assert.equal(warnings[0].code, "RUSTLEAKS_ENGINE_NOT_CLOSED");
    assert.match(warnings[0].message, /garbage collected without close\(\)/);
    // A second dropped engine is freed without a second warning.
    let collected = false;
    const registry = new FinalizationRegistry(() => {
      collected = true;
    });
    await (async () => {
      registry.register(await createEngine({ config: markerConfig }), undefined);
    })();
    await collect(() => collected);
    assert.ok(collected);
    await tick();
    assert.equal(warnings.length, 1);
    // A closed engine never warns.
    await (await createEngine({ config: markerConfig })).close();
  } finally {
    process.off("warning", listener);
  }
});

test("a scan in flight keeps its engine, even with no other reference", async () => {
  let collected = false;
  const registry = new FinalizationRegistry(() => {
    collected = true;
  });
  const big = "MARK-ABCD ".repeat(20_000);
  const scan = (async () => {
    const engine = await createEngine({ config: markerConfig });
    registry.register(engine, undefined);
    return engine.scanText(big);
  })();
  gc();
  const { findings } = await scan;
  assert.equal(findings.length, 20_000);
  assert.equal(findings.at(-1).secret, "ABCD");
  await collect(() => collected);
  assert.ok(collected, "the engine is collected after its scan");
});

test("overlapping scans keep their own AsyncLocalStorage values, also one that waited", async () => {
  const engine = await createEngine({ config: markerConfig, workers: 1 });
  const storage = new AsyncLocalStorage();
  const seen = await Promise.all(
    ["first", "second", "third"].map((name) =>
      storage.run(name, async () => {
        await engine.scanText("MARK-ABCD");
        const inside = storage.getStore();
        await engine.scanBytes(Buffer.from("MARK-EFGH"));
        return [inside, storage.getStore()];
      }),
    ),
  );
  assert.deepEqual(seen, [
    ["first", "first"],
    ["second", "second"],
    ["third", "third"],
  ]);
  await engine.close();
});

test("a panic in the addon rejects with LibraryError kind panic and leaves the engine usable", async () => {
  const engine = await createEngine({ config: markerConfig });
  try {
    for (const point of [1, 2, 3]) {
      testAddon.testPanic(point);
      const error = await rejection(engine.scanText("MARK-ABCD"));
      assert.ok(error instanceof rustleaks.LibraryError, `point ${point}: ${error}`);
      assert.equal(error.kind, "panic");
      assert.equal(error.message, "rustleaks caught an internal panic");
      assert.equal((await engine.scanText("MARK-ABCD")).findings.length, 1);
    }
    testAddon.testPanic(4);
    const build = await rejection(createEngine({ config: markerConfig }));
    assert.ok(build instanceof rustleaks.LibraryError);
    assert.equal(build.kind, "panic");
  } finally {
    testAddon.testPanic(0);
    await engine.close();
  }
});
