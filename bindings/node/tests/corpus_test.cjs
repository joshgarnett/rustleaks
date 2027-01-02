"use strict";

// Runs every case of the shared binding corpus in testdata/bindings/. The
// Rust test of the C ABI and the Go and Python tests read the same cases.
// The expected values are fixed by hand; a difference is a bug in the
// package or the addon, never a reason to change a case.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const { load, runfiles } = require("./support.cjs");

const rustleaks = load();

const corpus = runfiles("RUSTLEAKS_TEST_CORPUS");
const casesFile = /** @type {string} */ (corpus.find((file) => file.endsWith(path.join("bindings", "cases.json"))));
const corpusDirectory = path.dirname(casesFile);
const { cases } = JSON.parse(fs.readFileSync(casesFile, "utf8"));

// Corpus error names and the class that each one stands for.
const ERRORS = {
  config: rustleaks.ConfigError,
  rule_selection: rustleaks.ConfigError,
  input_too_large: rustleaks.InputTooLargeError,
  budget_exceeded: rustleaks.BudgetExceededError,
};

// Corpus kinds of ConfigError and the kinds of this package.
const CONFIG_KINDS = { config: "config", rule_selection: "ruleSelection" };

/** Joins corpus segments: strings are UTF-8 text, {"hex": ...} raw bytes. */
function segments(value) {
  return Buffer.concat(
    value.map((segment) => {
      if (typeof segment === "string") {
        return Buffer.from(segment, "utf8");
      }
      assert.deepEqual(Object.keys(segment), ["hex"]);
      assert.equal(segment.hex.length % 2, 0);
      return Buffer.from(segment.hex, "hex");
    }),
  );
}

function engineOptions(spec) {
  const options = {};
  if (spec.config !== null) {
    options.config = fs.readFileSync(path.join(corpusDirectory, spec.config));
  }
  if (spec.rules !== null) {
    options.rules = spec.rules;
  }
  if ("allow_comments" in spec) {
    options.allowComments = spec.allow_comments;
  }
  if ("decode_depth" in spec) {
    options.decodeDepth = spec.decode_depth;
  }
  if ("max_input_bytes" in spec) {
    options.maxInputBytes = spec.max_input_bytes;
  }
  if ("max_finding_records" in spec) {
    options.budget = { findingRecords: spec.max_finding_records };
  }
  if ("redaction" in spec) {
    options.redaction = spec.redaction;
  }
  if ("ignore_files" in spec) {
    options.ignoreFiles = spec.ignore_files.map(segments);
  }
  if ("baseline" in spec) {
    options.baseline = segments(spec.baseline);
  }
  return options;
}

// Building the built-in rules is slow in an unoptimized build, so cases
// with the same engine share one.
const engines = new Map();
function engine(spec) {
  const key = JSON.stringify(spec);
  if (!engines.has(key)) {
    const building = rustleaks.createEngine(engineOptions(spec));
    // A build that fails is checked by the case; keep the rejection handled.
    building.catch(() => undefined);
    engines.set(key, building);
  }
  return engines.get(key);
}

test.after(async () => {
  for (const building of engines.values()) {
    const built = await building.catch(() => undefined);
    await built?.close();
  }
});

async function run(testCase) {
  const built = await engine(testCase.engine);
  const scan = testCase.scan;
  return built.scanBytes(segments(scan.input), { path: scan.path });
}

test("the corpus is well formed", () => {
  const names = cases.map((each) => each.name);
  assert.ok(names.length >= 30);
  assert.equal(new Set(names).size, names.length);
  for (const each of cases) {
    if (each.expect.error !== null) {
      assert.deepEqual(each.expect.findings, [], each.name);
    }
  }
});

for (const testCase of cases) {
  test(testCase.name, async () => {
    const { error, findings: expected } = testCase.expect;
    if (error !== null) {
      let caught;
      try {
        await run(testCase);
      } catch (thrown) {
        caught = thrown;
      }
      assert.ok(caught instanceof ERRORS[error], `${error}: ${caught}`);
      if (caught instanceof rustleaks.ConfigError) {
        assert.equal(caught.kind, CONFIG_KINDS[error]);
      }
      assert.ok(caught.message);
      return;
    }
    const { findings } = await run(testCase);
    assert.equal(findings.length, expected.length, "finding count");
    findings.forEach((actual, index) => {
      const wanted = expected[index];
      const label = `finding ${index}`;
      assert.equal(actual.ruleId, wanted.rule_id, label);
      assert.deepEqual(Buffer.from(actual.secretBytes()), segments(wanted.secret), `${label} secret`);
      assert.deepEqual(Buffer.from(actual.matchBytes()), segments(wanted.match), `${label} match`);
      if ("line" in wanted) {
        assert.deepEqual(Buffer.from(actual.lineBytes()), segments(wanted.line), `${label} line`);
      }
      assert.deepEqual(
        [actual.startLine, actual.endLine, actual.startColumn, actual.endColumn],
        [wanted.start_line, wanted.end_line, wanted.start_column, wanted.end_column],
        `${label} position`,
      );
      assert.deepEqual(
        [actual.lastLine, actual.lastColumn],
        [wanted.last_line ?? wanted.end_line, wanted.last_column ?? wanted.end_column],
        `${label} last line and column`,
      );
      assert.equal(actual.fingerprint, wanted.fingerprint, `${label} fingerprint`);
      assert.deepEqual(actual.secretRange, wanted.secret_range, `${label} secret range`);
      assert.equal(actual.path, testCase.scan.path, `${label} path`);
      // Without "required" the finding has none.
      const required = wanted.required ?? [];
      assert.equal(actual.required.length, required.length, `${label} required count`);
      actual.required.forEach((helper, slot) => {
        const want = required[slot];
        const name = `${label} required ${slot}`;
        assert.equal(helper.ruleId, want.rule_id, name);
        // These messages leave the values out, since they can hold secrets.
        assert.ok(Buffer.from(helper.secretBytes()).equals(segments(want.secret)), `${name} secret differs`);
        assert.ok(Buffer.from(helper.matchBytes()).equals(segments(want.match)), `${name} match differs`);
        if ("line" in want) {
          assert.ok(Buffer.from(helper.lineBytes()).equals(segments(want.line)), `${name} line differs`);
        }
        assert.deepEqual(
          [helper.startLine, helper.endLine, helper.startColumn, helper.endColumn],
          [want.start_line, want.end_line, want.start_column, want.end_column],
          `${name} position`,
        );
        assert.deepEqual(
          [helper.lastLine, helper.lastColumn],
          [want.last_line ?? want.end_line, want.last_column ?? want.end_column],
          `${name} last line and column`,
        );
        assert.deepEqual(helper.secretRange, want.secret_range, `${name} secret range`);
      });
    });
    const input = segments(testCase.scan.input);
    for (const { percent, text } of testCase.expect.redacted ?? []) {
      if (text === null) {
        assert.throws(() => rustleaks.redactText(input, findings, percent), RangeError, `percent ${percent} is rejected`);
        continue;
      }
      // The message leaves the texts out, since they can hold secrets.
      assert.ok(Buffer.from(rustleaks.redactText(input, findings, percent)).equals(segments(text)), `redacted at ${percent}`);
    }
  });
}
