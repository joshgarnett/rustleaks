"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const smoke = require("./smoke_ts/index.js");

test("the compiled CommonJS output runs", () => {
  assert.deepEqual(smoke.summarize("é"), { bytes: 2, text: "hello, é" });
  assert.equal(smoke.greeting("node"), "hello, node");
});

test("the output is readable CommonJS with one declaration per source", () => {
  const directory = path.join(__dirname, "smoke_ts");
  assert.deepEqual(fs.readdirSync(directory).sort(), [
    "greeting.d.ts",
    "greeting.js",
    "index.d.ts",
    "index.js",
  ]);
  const javascript = fs.readFileSync(path.join(directory, "index.js"), "utf8");
  assert.match(javascript, /require\("\.\/greeting"\)/);
  assert.match(javascript, /\n {4}return \{ bytes: Buffer\.byteLength\(text, "utf8"\)/);
  const declaration = fs.readFileSync(path.join(directory, "index.d.ts"), "utf8");
  assert.match(declaration, /export declare function summarize\(text: string\): Summary;/);
});

test("environment values expand runfiles paths", () => {
  const { SMOKE_SOURCE, TEST_SRCDIR } = process.env;
  assert.ok(SMOKE_SOURCE && TEST_SRCDIR);
  const source = path.join(TEST_SRCDIR, SMOKE_SOURCE);
  assert.match(fs.readFileSync(source, "utf8"), /export function summarize/);
});

test("the launcher variables stay out of the tests", () => {
  for (const name of Object.keys(process.env)) {
    assert.ok(!name.startsWith("RUSTLEAKS_NODE_LAUNCHER_"), name);
  }
});
