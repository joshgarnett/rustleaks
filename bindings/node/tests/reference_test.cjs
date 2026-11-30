"use strict";

// Compares the package with rustleaks-core on a fixed set of files.
// //crates/rustleaks-eval:binding_reference writes, at build time, the
// findings that rustleaks-core reports for each file. This test scans the
// same files through the package and requires the same findings in the
// same order. It compares two implementations; it stores no expected
// values. The Go and Python reference tests do the same.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");

const { load, repoFile, runfiles } = require("./support.cjs");

const { createEngine } = load();

const reference = /** @type {string} */ (runfiles("RUSTLEAKS_TEST_REFERENCE").find((file) => file.endsWith("binding-reference.json")));

/** The scanned form of a file, as the reference tool makes it. */
function content(data, variant) {
  switch (variant) {
    case "file":
      return data;
    case "crlf":
      return Buffer.from(data.toString("latin1").replaceAll("\n", "\r\n"), "latin1");
    case "no-final-newline":
      assert.equal(data.at(-1), 0x0a, "no final line break to remove");
      return data.subarray(0, -1);
    default:
      throw new Error(`unknown variant ${variant}`);
  }
}

const hex = (bytes) => Buffer.from(bytes).toString("hex");

/** The differences between the package findings and the core findings. */
function compare(got, want, path) {
  const out = [];
  if (got.length !== want.length) {
    out.push(`${got.length} findings, core reported ${want.length}`);
  }
  for (let index = 0; index < Math.min(got.length, want.length); index += 1) {
    const g = got[index];
    const w = want[index];
    const fields = {
      ruleId: [g.ruleId, w.rule_id],
      description: [g.description, w.description],
      tags: [g.tags, w.tags],
      secret: [hex(g.secretBytes()), w.secret],
      match: [hex(g.matchBytes()), w.match],
      line: [hex(g.lineBytes()), w.line],
      startLine: [g.startLine, w.start_line],
      endLine: [g.endLine, w.end_line],
      startColumn: [g.startColumn, w.start_column],
      endColumn: [g.endColumn, w.end_column],
      secretRange: [g.secretRange, w.secret_range],
      matchRange: [g.matchRange, w.match_range],
      entropy: [g.entropy, w.entropy],
      path: [g.path, path],
    };
    for (const [name, [gotValue, wantValue]] of Object.entries(fields)) {
      try {
        assert.deepStrictEqual(gotValue, wantValue);
      } catch {
        out.push(`finding ${index} ${name} = ${JSON.stringify(gotValue)}, core ${JSON.stringify(wantValue)}`);
      }
    }
    if (out.length > 0) {
      // Later findings usually differ for the same reason.
      break;
    }
  }
  return out;
}

test("findings match core", async (t) => {
  const { inputs } = JSON.parse(fs.readFileSync(reference, "utf8"));
  assert.ok(inputs.length > 0);
  const files = new Map();
  for (const item of inputs) {
    if (!files.has(item.path)) {
      files.set(item.path, fs.readFileSync(repoFile(item.path)));
    }
  }
  const failures = [];
  let findings = 0;
  const rules = new Set();
  const engine = await createEngine();
  try {
    for (const item of inputs) {
      const result = await engine.scanBytes(content(files.get(item.path), item.variant), { path: item.path });
      const difference = compare(result.findings, item.findings, item.path);
      if (difference.length > 0) {
        failures.push(`${item.path} (${item.variant}): ${difference.join("; ")}`);
      }
      findings += item.findings.length;
      for (const finding of item.findings) {
        rules.add(finding.rule_id);
      }
    }
  } finally {
    await engine.close();
  }
  assert.deepEqual(failures, [], `${failures.length} of ${inputs.length} inputs differ from core`);
  assert.ok(findings > 0);
  t.diagnostic(`${inputs.length} inputs from ${files.size} files, ${findings} findings, ${rules.size} rules`);
});

test("compare reports each field", () => {
  const want = {
    rule_id: "rule",
    description: "d",
    tags: ["t"],
    secret: hex(Buffer.from("s")),
    match: hex(Buffer.from("m")),
    line: hex(Buffer.from("l")),
    start_line: 1,
    end_line: 1,
    start_column: 2,
    end_column: 3,
    secret_range: [1, 2],
    match_range: null,
    entropy: 0.5,
  };
  const bytes = (text) => () => new Uint8Array(Buffer.from(text));
  const same = {
    ruleId: "rule",
    description: "d",
    tags: ["t"],
    secretBytes: bytes("s"),
    matchBytes: bytes("m"),
    lineBytes: bytes("l"),
    startLine: 1,
    endLine: 1,
    startColumn: 2,
    endColumn: 3,
    secretRange: [1, 2],
    matchRange: null,
    entropy: 0.5,
    path: "p",
  };
  assert.deepEqual(compare([same], [want], "p"), []);
  for (const [name, value] of Object.entries({
    tags: [],
    secretBytes: bytes("x"),
    lineBytes: bytes("l\r"),
    endColumn: 4,
    matchRange: [0, 0],
    entropy: 0.25,
    path: "q",
  })) {
    assert.notDeepEqual(compare([{ ...same, [name]: value }], [want], "p"), [], name);
  }
  assert.notDeepEqual(compare([], [want], "p"), []);
});
