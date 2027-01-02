"use strict";

// Checks the native layer of the Node package through the addon directly.
// Key-shaped values are built at run time.

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { Worker } = require("node:worker_threads");

const { addonPath, engineSlots, read, scanSlots } = require("./result.cjs");

const shippedPath = addonPath("RUSTLEAKS_NODE_ADDON");
const testPath = addonPath("RUSTLEAKS_NODE_TEST_ADDON");
const addon = require(testPath);

const key = "AKIA" + "LALEMEL33243OLIB";
const keyLine = `aws_access_key_id = ${key}\n`;
const tokenConfig = "[[rules]]\nid = \"token\"\ndescription = \"A synthetic token\"\nregex = 'TOK[0-9]+'\nkeywords = [\"tok\"]\ntags = [\"synthetic\"]\n";

async function rejects(promise) {
  try {
    await promise;
  } catch (failure) {
    return failure;
  }
  assert.fail("expected a rejection");
}

function throws(call) {
  try {
    call();
  } catch (failure) {
    return failure;
  }
  assert.fail("expected a throw");
}

test("the shipped addon exports the version constants and no test hook", () => {
  const shipped = require(shippedPath);
  assert.equal(shipped.nativeAbi, 3);
  assert.equal(shipped.resultFormat, 2);
  assert.equal(shipped.napiVersion, 8);
  assert.equal(typeof shipped.version, "string");
  assert.equal(shipped.version, addon.version);
  assert.match(shipped.builtinRulesSha256, /^[0-9a-f]{64}$/);
  assert.equal(shipped.builtinRulesSha256, addon.builtinRulesSha256);
  for (const hook of ["testPanic", "testCopiedBytes", "testHold", "testHoldAtPoll", "testHeld", "testRelease", "testNoteScans"]) {
    assert.equal(shipped[hook], undefined, hook);
    assert.equal(typeof addon[hook], "function", hook);
  }
});

test("each addon image rejects the handles of the other", async () => {
  const shipped = require(shippedPath);
  for (const [owner, other] of [
    [addon, shipped],
    [shipped, addon],
  ]) {
    const engine = await owner.engineNew(tokenConfig, undefined, engineSlots());
    const input = owner.inputNew(new Uint8Array(4));
    const cancel = owner.cancelNew();
    assert.equal(throws(() => other.engineInfo(engine)).status, 1);
    assert.equal((await rejects(other.scan(engine, "TOK1"))).status, 1);
    assert.equal(throws(() => other.inputFree(input)).status, 1);
    assert.equal(throws(() => other.cancelSet(cancel)).status, 1);
    const own = await other.engineNew(tokenConfig, undefined, engineSlots());
    assert.equal((await rejects(other.scan(own, input))).status, 1);
    assert.equal((await rejects(other.scan(own, "TOK1", undefined, undefined, cancel))).status, 1);
    // The handles still work in the image that made them.
    assert.equal(read(await owner.scan(engine, input)).findings.length, 0);
    owner.cancelSet(cancel);
    assert.equal(read(await owner.scan(engine, "TOK1", undefined, undefined, cancel)).termination, 1);
    await other.engineClose(own);
    await owner.engineClose(engine);
  }
});

test("the built-in rules scan text and bytes", async () => {
  const engine = await addon.engineNew(undefined, undefined, engineSlots());
  const info = addon.engineInfo(engine);
  assert.equal(info.maxInputBytes, 10_000_000);
  assert.equal(info.maxResultBytes, 64 * 1024 * 1024);
  assert.ok(info.rules.length > 200);
  assert.ok(info.rules.some((rule) => rule.id === "aws-access-token"));
  const text = read(await addon.scan(engine, keyLine, "config/app.env"));
  assert.equal(text.termination, 0);
  const finding = text.findings.find((each) => each.ruleId === "aws-access-token");
  assert.ok(finding);
  assert.equal(finding.secret, key);
  assert.equal(finding.line, keyLine.trimEnd());
  assert.deepEqual([finding.startLine, finding.startColumn], [1, 21]);
  assert.deepEqual([finding.lastLine, finding.lastColumn], [1, 40]);
  assert.equal(finding.fingerprint, "config/app.env:aws-access-token:1");
  assert.deepEqual(finding.secretRange, [20, 40]);
  const bytes = read(await addon.scan(engine, addon.inputNew(Buffer.from(keyLine)), new TextEncoder().encode("a\\b")));
  // The fingerprint holds the path, whose length moves the byte offsets.
  const withoutPath = ({ fingerprint, lineOffset, ...rest }) => rest;
  assert.deepEqual(bytes.findings.map(withoutPath), text.findings.map(withoutPath));
  // On Windows the fingerprint has / for each \ of the path, as in the command.
  const bytePath = process.platform === "win32" ? "a/b" : "a\\b";
  assert.deepEqual(
    bytes.findings.map((each) => each.fingerprint),
    text.findings.map((each) => `${bytePath}:${each.ruleId}:${each.startLine}`),
  );
  await addon.engineClose(engine);
});

test("ignore files and a baseline leave out findings", async () => {
  const input = "TOK1\nTOK2\nTOK3\n";
  const lines = async (...filters) => {
    const engine = await addon.engineNew(tokenConfig, undefined, engineSlots(), ...filters);
    const result = read(await addon.scan(engine, input, "app.env"));
    await addon.engineClose(engine);
    return result.findings.map((each) => each.startLine);
  };
  assert.deepEqual(await lines(["app.env:token:1\n", new TextEncoder().encode("app.env:token:3")]), [2]);
  const report = JSON.stringify([
    {
      RuleID: "token",
      Description: "A synthetic token",
      StartLine: 2,
      EndLine: 2,
      StartColumn: 2,
      EndColumn: 5,
      Match: "TOK2",
      Secret: "TOK2",
      File: "app.env",
      Entropy: 2,
    },
  ]);
  assert.deepEqual(await lines(undefined, report), [1, 3]);
  assert.deepEqual(await lines([], new TextEncoder().encode(report)), [1, 3]);
});

test("findings on one line share it and carry their tags", async () => {
  const engine = await addon.engineNew(tokenConfig, ["token"], engineSlots());
  // Core shares a line of 4,096 bytes or more between its findings; a
  // shorter line is copied into each finding and stored for each.
  const long = "TOK1 TOK2 " + "x".repeat(5000);
  const result = read(await addon.scan(engine, `${long}\nTOK3 TOK4\n`));
  assert.deepEqual(result.findings.map((each) => each.secret), ["TOK1", "TOK2", "TOK3", "TOK4"]);
  assert.deepEqual(result.findings[0].tags, ["synthetic"]);
  assert.equal(result.findings[0].description, "A synthetic token");
  assert.equal(result.findings[0].line, long);
  assert.equal(result.findings[1].line, long);
  assert.equal(result.findings[0].lineOffset, result.findings[1].lineOffset);
  // As in Gitleaks reports, a line after the first starts with its newline.
  assert.equal(result.findings[3].line, "\nTOK3 TOK4");
  assert.notEqual(result.findings[2].lineOffset, result.findings[3].lineOffset);
  assert.ok(result.usage[2] >= 3);
  await addon.engineClose(engine);
});

test("incomplete scans resolve with their termination and usage", async () => {
  const engine = await addon.engineNew(tokenConfig, undefined, engineSlots({ 12: 200 }));
  const budget = read(await addon.scan(engine, "TOK1", undefined, scanSlots({ 6: 0 })));
  assert.deepEqual([budget.termination, budget.budget, budget.limit, budget.requested], [3, 3, 0, 1]);
  assert.equal(budget.findings.length, 0);
  const cancel = addon.cancelNew();
  addon.cancelSet(cancel);
  const cancelled = read(await addon.scan(engine, "TOK1", undefined, undefined, cancel));
  assert.equal(cancelled.termination, 1);
  assert.deepEqual(cancelled.usage, [0, 0, 0, 0, 0, 0]);
  const late = read(await addon.scan(engine, "TOK1", undefined, undefined, undefined, 0));
  assert.equal(late.termination, 2);
  const large = read(await addon.scan(engine, "TOK1 TOK2 TOK3"));
  assert.equal(large.termination, 5);
  assert.ok(large.required > 200);
  await addon.engineClose(engine);
});

test("failures are plain objects with a status", async () => {
  assert.equal((await rejects(addon.engineNew("[", undefined, engineSlots()))).status, 3);
  assert.equal((await rejects(addon.engineNew(undefined, ["no-such-rule"], engineSlots()))).status, 4);
  const tooMany = Array.from({ length: 4097 }, (_, index) => `rule-${index}`);
  const tooManyError = await rejects(addon.engineNew(undefined, tooMany, engineSlots()));
  assert.equal(tooManyError.status, 4);
  assert.match(tooManyError.message, /4096/);
  assert.equal((await rejects(addon.engineNew(undefined, [], engineSlots()))).status, 1);
  assert.equal((await rejects(addon.engineNew(undefined, undefined, engineSlots({ 10: 0 })))).status, 1);
  assert.equal((await rejects(addon.engineNew(tokenConfig, undefined, engineSlots(), "a:b:1"))).status, 1);
  assert.equal((await rejects(addon.engineNew(tokenConfig, undefined, engineSlots(), [1]))).status, 1);
  assert.equal((await rejects(addon.engineNew(tokenConfig, undefined, engineSlots(), undefined, 1))).status, 1);
  const baseline = await rejects(addon.engineNew(tokenConfig, undefined, engineSlots(), undefined, '[{"Secret": "TOK9'));
  assert.equal(baseline.status, 3);
  assert.doesNotMatch(baseline.message, /TOK9/);
  const engine = await addon.engineNew(tokenConfig, undefined, engineSlots({ 11: 8 }));
  const forged = throws(() => addon.engineInfo({}));
  assert.equal(forged.status, 1);
  assert.ok(!(forged instanceof Error));
  assert.equal(throws(() => addon.engineInfo(addon.cancelNew())).status, 1);
  assert.equal((await rejects(addon.scan(engine, "123456789"))).status, 6);
  assert.equal((await rejects(addon.scan(engine, "x", "p".repeat(32_769)))).status, 1);
  assert.equal((await rejects(addon.scan(engine, "x", new Uint8Array(32_769)))).status, 1);
  read(await addon.scan(engine, "x", "p".repeat(32_768)));
  const input = addon.inputNew(new Uint8Array(4));
  read(await addon.scan(engine, input));
  assert.equal((await rejects(addon.scan(engine, input))).status, 1);
  assert.equal(throws(() => addon.inputNew(new Uint8Array(new SharedArrayBuffer(4)))).status, 1);
  assert.equal(throws(() => addon.inputNew(new Float64Array(1))).status, 1);
  await addon.engineClose(engine);
  await addon.engineClose(engine);
  // The size check comes before the closed check.
  assert.equal((await rejects(addon.scan(engine, "123456789"))).status, 6);
  assert.equal((await rejects(addon.scan(engine, "x"))).status, 7);
  assert.equal(throws(() => addon.engineInfo(engine)).status, 7);
});

test("invalid scans fail before the path or the input is copied", async () => {
  const size = 1 << 20;
  const text = "x".repeat(size);
  const engine = await addon.engineNew(tokenConfig, undefined, engineSlots({ 11: size }));
  // The bytes that `call` copied out of JavaScript values.
  const copiedBy = async (call) => {
    const before = addon.testCopiedBytes();
    const failure = await rejects(call());
    return { status: failure.status, copied: addon.testCopiedBytes() - before };
  };
  // Neither the long path nor the input is copied.
  assert.deepEqual(await copiedBy(() => addon.scan(engine, text, "p".repeat(32_769))), { status: 1, copied: 0 });
  assert.deepEqual(await copiedBy(() => addon.scan(engine, text, new Uint8Array(32_769))), { status: 1, copied: 0 });
  // The override slots are copied and checked, the input is not.
  const badOverrides = await copiedBy(() => addon.scan(engine, text, undefined, scanSlots({ 2: 101 })));
  assert.equal(badOverrides.status, 1);
  assert.ok(badOverrides.copied < size, String(badOverrides.copied));
  assert.deepEqual(await copiedBy(() => addon.scan(engine, text + "x")), { status: 6, copied: 0 });
  // A rejected scan does not take an input handle, so it still scans.
  const input = addon.inputNew(new Uint8Array(4));
  assert.equal((await rejects(addon.scan(engine, input, "p".repeat(32_769)))).status, 1);
  assert.equal((await rejects(addon.scan(engine, input, undefined, scanSlots({ 2: 101 })))).status, 1);
  // A scan that passes the checks copies the input once.
  const before = addon.testCopiedBytes();
  assert.equal(read(await addon.scan(engine, text)).findings.length, 0);
  assert.equal(addon.testCopiedBytes() - before, size);
  await addon.engineClose(engine);
  assert.deepEqual(await copiedBy(() => addon.scan(engine, text)), { status: 7, copied: 0 });
  const other = await addon.engineNew(tokenConfig, undefined, engineSlots());
  assert.equal(read(await addon.scan(other, input)).findings.length, 0);
  await addon.engineClose(other);
});

test("a panic in a callback rejects with the panic status and the engine stays usable", async () => {
  const engine = await addon.engineNew(tokenConfig, undefined, engineSlots());
  for (const point of [1, 2, 3]) {
    addon.testPanic(point);
    const failure = await rejects(addon.scan(engine, "TOK1"));
    assert.deepEqual(failure, { status: 8, message: "rustleaks caught an internal panic" });
    assert.equal(read(await addon.scan(engine, "TOK1")).findings.length, 1);
  }
  addon.testPanic(4);
  assert.equal((await rejects(addon.engineNew(tokenConfig, undefined, engineSlots()))).status, 8);
  addon.testPanic(0);
  await addon.engineClose(engine);
});

test("a rule with 200 nested groups builds and scans on a pool thread", async () => {
  const pattern = "(".repeat(200) + "NEST-[0-9]{4}" + ")".repeat(200);
  const config = `[[rules]]\nid = "synthetic-nested"\nregex = '''${pattern}'''\nkeywords = ["nest-"]\n`;
  const engine = await addon.engineNew(config, undefined, engineSlots());
  const result = read(await addon.scan(engine, "x NEST-1234 y\n"));
  assert.deepEqual(result.findings.map((each) => each.secret), ["NEST-1234"]);
  await addon.engineClose(engine);
});

test("many scans at once all complete", async () => {
  const engine = await addon.engineNew(tokenConfig, undefined, engineSlots({ 10: 2 }));
  const results = await Promise.all(Array.from({ length: 32 }, (_, index) => addon.scan(engine, `TOK${index}`)));
  assert.deepEqual(results.map((buffer) => read(buffer).findings[0].secret), Array.from({ length: 32 }, (_, index) => `TOK${index}`));
  await addon.engineClose(engine);
});

test("Workers load the addon, scan and end without a crash", async () => {
  const source = `
    const { parentPort, workerData } = require("node:worker_threads");
    const addon = require(workerData.addon);
    const slots = new Float64Array(13).fill(Number.NaN);
    addon.engineNew(workerData.config, undefined, slots).then((engine) => {
      parentPort.postMessage("ready");
      for (let index = 0; index < 4; index += 1) addon.scan(engine, "TOK1 ".repeat(50000));
    });
  `;
  for (let round = 0; round < 6; round += 1) {
    const worker = new Worker(source, { eval: true, workerData: { addon: testPath, config: tokenConfig } });
    await new Promise((resolve, reject) => {
      worker.once("message", resolve);
      worker.once("error", reject);
    });
    await worker.terminate();
  }
  const engine = await addon.engineNew(tokenConfig, undefined, engineSlots());
  assert.equal(read(await addon.scan(engine, "TOK1")).findings.length, 1);
  await addon.engineClose(engine);
});

test("an exit with scans and a build in flight ends cleanly", () => {
  const source = `
    const addon = require(process.argv[1]);
    const slots = new Float64Array(13).fill(Number.NaN);
    addon.engineNew(process.argv[2], undefined, slots).then((engine) => {
      for (let index = 0; index < 4; index += 1) addon.scan(engine, "TOK1 ".repeat(200000));
      addon.engineNew(undefined, undefined, slots);
      setImmediate(() => process.exit(3));
    });
  `;
  const child = spawnSync(process.execPath, ["-e", source, testPath, tokenConfig], { encoding: "utf8" });
  assert.equal(child.signal, null);
  assert.equal(child.stderr, "");
  assert.equal(child.status, 3);
});
