"use strict";

// Output secrecy: no secret, match or line in console.log, util.inspect,
// JSON.stringify or spread, and no clone of an engine, result or finding.

const assert = require("node:assert/strict");
const { Console } = require("node:console");
const { Writable } = require("node:stream");
const test = require("node:test");
const util = require("node:util");
const { MessageChannel } = require("node:worker_threads");

const { awsKey, load } = require("./support.cjs");

const { createEngine } = load();

let engine;
let result;
let key;
test.before(async () => {
  engine = await createEngine({ rules: ["aws-access-token"] });
  key = awsKey();
  result = await engine.scanText(`first line\naws_access_key_id = ${key}\n`, { path: "config/app.env" });
});
test.after(() => engine.close());

function printed(value) {
  let text = "";
  const sink = new Writable({
    write(chunk, _encoding, done) {
      text += chunk;
      done();
    },
  });
  new Console({ stdout: sink }).log(value);
  return text;
}

test("a finding has the documented fields and decoded text", () => {
  const [finding] = result.findings;
  assert.deepEqual(Object.keys(finding), [
    "ruleId",
    "description",
    "tags",
    "path",
    "startLine",
    "endLine",
    "startColumn",
    "endColumn",
    "secretRange",
    "matchRange",
    "entropy",
  ]);
  assert.equal(finding.secret, key);
  assert.equal(finding.match, key);
  assert.equal(finding.line, `\naws_access_key_id = ${key}`);
  assert.deepEqual([finding.startLine, finding.startColumn, finding.endColumn], [2, 22, 41]);
  assert.deepEqual(finding.secretRange, [31, 51]);
  assert.ok(Object.isFrozen(finding) && Object.isFrozen(result) && Object.isFrozen(result.findings));
  assert.equal(Object.prototype.toString.call(finding), "[object Finding]");
  for (const name of ["secret", "match", "line"]) {
    assert.ok(!Object.hasOwn(finding, name));
  }
});

test("no output shows the secret, the match or the line", () => {
  const [finding] = result.findings;
  const outputs = {
    "console.log finding": printed(finding),
    "console.log result": printed(result),
    "console.log engine": printed(engine),
    "util.inspect showHidden getters": util.inspect(finding, { showHidden: true, getters: true, depth: Infinity }),
    "util.inspect result": util.inspect(result, { showHidden: true, getters: true, depth: Infinity }),
    "util.format": util.format("%o %O %j", finding, finding, finding),
    "JSON.stringify finding": JSON.stringify(finding),
    "JSON.stringify result": JSON.stringify(result),
    spread: util.inspect({ ...finding }, { showHidden: true, getters: true }),
    "Object.assign": JSON.stringify(Object.assign({}, finding)),
    "String finding": String(finding),
    "toJSON": JSON.stringify(finding.toJSON()),
  };
  for (const [name, output] of Object.entries(outputs)) {
    assert.ok(!output.includes(key.slice(4)), `${name} shows the secret: ${output}`);
    assert.ok(!output.includes("aws_access_key_id ="), `${name} shows the line`);
  }
  assert.match(outputs["console.log finding"], /^Finding \{\n {2}ruleId: 'aws-access-token'/);
  assert.match(outputs["console.log engine"], /^Engine \{ workers: \d+, maxInputBytes: 10000000, closed: false, rules: 1 \}/);
  assert.equal(JSON.parse(outputs["JSON.stringify finding"]).path, "config/app.env");
  assert.deepEqual(Object.keys(JSON.parse(outputs["JSON.stringify result"])), ["findings", "usage"]);
});

test("structuredClone and postMessage throw for an engine, a result, a finding and an array of findings", () => {
  const [finding] = result.findings;
  const values = {
    engine,
    result,
    finding,
    findings: result.findings,
    "copied array": [...result.findings],
    "object holding a finding": { finding },
  };
  const { port1, port2 } = new MessageChannel();
  try {
    for (const [name, value] of Object.entries(values)) {
      assert.throws(() => structuredClone(value), { name: "DataCloneError" }, name);
      assert.throws(() => port1.postMessage(value), { name: "DataCloneError" }, name);
    }
    // toJSON and the byte methods give what can be sent.
    assert.deepEqual(structuredClone(finding.toJSON()).ruleId, "aws-access-token");
    assert.deepEqual(Buffer.from(structuredClone(finding.secretBytes())).toString(), key);
  } finally {
    port1.close();
    port2.close();
  }
});

test("byte methods return a new, independent array each time", () => {
  const [finding] = result.findings;
  for (const method of ["secretBytes", "matchBytes", "lineBytes"]) {
    const first = finding[method]();
    const second = finding[method]();
    assert.notEqual(first, second);
    assert.notEqual(first.buffer, second.buffer);
    assert.equal(first.byteOffset, 0);
    assert.equal(first.buffer.byteLength, first.byteLength);
    first.fill(0);
    assert.deepEqual(second, finding[method]());
  }
  assert.equal(Buffer.from(finding.secretBytes()).toString(), key);
  assert.equal(finding.secret, key);
});

test("findings on one long line share it and decode it once, and share tag lists", async () => {
  const marker = await createEngine({
    config: [
      "[[rules]]\nid = \"t\"\nregex = 'TOK[0-9]+'\nkeywords = [\"tok\"]\ntags = [\"one\", \"two\"]\n",
      "[[rules]]\nid = \"u\"\nregex = 'UNT[0-9]+'\nkeywords = [\"unt\"]\ntags = [\"two\"]\n",
    ].join(""),
  });
  const long = "TOK1 TOK2 " + "x".repeat(5000);
  const { findings } = await marker.scanText(`${long}\nTOK3 UNT4\n`);
  assert.deepEqual(
    findings.map((each) => each.secret),
    ["TOK1", "TOK2", "TOK3", "UNT4"],
  );
  // Count the decodes of the long line: the package decodes with a
  // TextDecoder, so a wrapper on the prototype sees each call.
  const decode = TextDecoder.prototype.decode;
  let decodes = 0;
  /** @param {Parameters<InstanceType<typeof TextDecoder>["decode"]>} args */
  TextDecoder.prototype.decode = function (...args) {
    const text = decode.apply(this, args);
    if (text === long) {
      decodes += 1;
    }
    return text;
  };
  try {
    assert.equal(findings[0].line, long);
    assert.equal(findings[1].line, long);
    assert.equal(findings[0].line, long);
  } finally {
    TextDecoder.prototype.decode = decode;
  }
  assert.equal(decodes, 1);
  assert.equal(findings[2].line, "\nTOK3 UNT4");
  // Findings of one rule share one frozen tag list; another rule has its own.
  assert.deepEqual(findings[0].tags, ["one", "two"]);
  assert.equal(findings[0].tags, findings[1].tags);
  assert.equal(findings[0].tags, findings[2].tags);
  assert.deepEqual(findings[3].tags, ["two"]);
  assert.ok(Object.isFrozen(findings[3].tags));
  await marker.close();
});
