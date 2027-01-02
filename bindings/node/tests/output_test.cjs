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

const { createEngine, redactText } = load();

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
    "fingerprint",
    "startLine",
    "endLine",
    "startColumn",
    "endColumn",
    "lastLine",
    "lastColumn",
    "secretRange",
    "matchRange",
    "entropy",
    "required",
  ]);
  assert.deepEqual(finding.required, []);
  assert.ok(Object.isFrozen(finding.required));
  assert.equal(finding.secret, key);
  assert.equal(finding.match, key);
  assert.equal(finding.line, `\naws_access_key_id = ${key}`);
  assert.deepEqual([finding.startLine, finding.startColumn, finding.endColumn], [2, 22, 41]);
  assert.deepEqual([finding.lastLine, finding.lastColumn], [2, 41]);
  assert.equal(finding.fingerprint, "config/app.env:aws-access-token:2");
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

// A rule with a required rule, whose helper value can be a secret of its own.
const COMPOSITE = `
[[rules]]
id = "primary"
regex = '''PRIMARY=([a-z0-9-]{12})'''
secretGroup = 1
  [[rules.required]]
  id = "helper"

[[rules]]
id = "helper"
regex = '''AUX=([a-z0-9-]{12})'''
secretGroup = 1
skipReport = true
`;

test("required findings carry their values and no output shows them", async () => {
  // Built at run time, so that no committed line holds a whole value.
  const primary = ["first", "secret"].join("-");
  const helper = ["other", "secret"].join("-");
  const text = `PRIMARY=${primary}\nAUX=${helper}`;
  const composite = await createEngine({ config: COMPOSITE });
  try {
    const { findings } = await composite.scanText(text);
    assert.equal(findings.length, 1);
    const [finding] = findings;
    assert.equal(finding.required.length, 1);
    const [required] = finding.required;
    assert.deepEqual(Object.keys(required), [
      "ruleId",
      "startLine",
      "endLine",
      "startColumn",
      "endColumn",
      "lastLine",
      "lastColumn",
      "secretRange",
      "matchRange",
    ]);
    assert.equal(required.ruleId, "helper");
    // These messages leave the values out, since they hold secrets.
    assert.ok(required.secret === helper, "the helper secret differs");
    assert.ok(required.match === `AUX=${helper}`, "the helper match differs");
    assert.ok(required.line === `\nAUX=${helper}`, "the helper line differs");
    assert.ok(Buffer.from(required.secretBytes()).toString() === helper, "the helper bytes differ");
    // Line 2, where columns count from 2.
    assert.deepEqual([required.startLine, required.endLine, required.startColumn, required.endColumn], [2, 2, 2, 17]);
    assert.deepEqual(required.secretRange, [25, 37]);
    assert.deepEqual(required.matchRange, [21, 37]);
    assert.ok(Object.isFrozen(required) && Object.isFrozen(finding.required));
    assert.equal(Object.prototype.toString.call(required), "[object RequiredFinding]");
    const outputs = {
      "console.log finding": printed(finding),
      "console.log required": printed(required),
      "util.inspect finding": util.inspect(finding, { showHidden: true, getters: true, depth: Infinity }),
      "util.inspect required": util.inspect(required, { showHidden: true, getters: true, depth: Infinity }),
      "util.format": util.format("%o %O %j", finding, required, required),
      "JSON.stringify finding": JSON.stringify(finding),
      "JSON.stringify required": JSON.stringify(required),
      spread: util.inspect({ ...required }, { showHidden: true, getters: true }),
      "String required": String(required),
    };
    for (const [name, output] of Object.entries(outputs)) {
      assert.ok(!output.includes(helper), `${name} shows the helper secret`);
      assert.ok(!output.includes(primary), `${name} shows the secret`);
    }
    assert.match(outputs["console.log required"], /^RequiredFinding \{\n {2}ruleId: 'helper'/);
    assert.deepEqual(JSON.parse(outputs["JSON.stringify finding"]).required, [
      {
        ruleId: "helper",
        startLine: 2,
        endLine: 2,
        startColumn: 2,
        endColumn: 17,
        lastLine: 2,
        lastColumn: 17,
        secretRange: [25, 37],
        matchRange: [21, 37],
      },
    ]);
    assert.throws(() => structuredClone(required), { name: "DataCloneError" });
    assert.throws(() => structuredClone(finding.required), { name: "DataCloneError" });

    // redactText masks the helper secret too, from the findings or their JSON.
    const masked = "PRIMARY=REDACTED\nAUX=REDACTED";
    assert.ok(redactText(text, findings) === masked, "redactText leaves a secret");
    assert.ok(redactText(text, findings.map((each) => each.toJSON())) === masked, "redactText of JSON leaves a secret");

    // With the redaction option, the helper secret is masked in its fields.
    const redacted = await composite.scanText(text, { redaction: 100 });
    const [hidden] = redacted.findings[0].required;
    assert.ok(hidden.secret === "REDACTED", "the helper secret is not masked");
    assert.ok(hidden.match === "AUX=REDACTED", "the helper match is not masked");
    assert.ok(!hidden.line.includes(helper), "the helper line holds the secret");
    assert.deepEqual(hidden.secretRange, [25, 37]);
  } finally {
    await composite.close();
  }
});
