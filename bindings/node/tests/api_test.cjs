"use strict";

// The public API: exports, defaults, option checks, the check order, input
// edge cases, byte paths, errors and per-scan options.

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { awsKey, load, markerConfig, packageVersion, rejection, runfiles } = require("./support.cjs");

const rustleaks = load();
const { createEngine } = rustleaks;

// The exports of the package, also read by the npm consumer test.
const EXPORTS = JSON.parse(fs.readFileSync(path.join(__dirname, "exports.json"), "utf8"));

let marker;
test.before(async () => {
  marker = await createEngine({ config: markerConfig });
});
test.after(() => marker.close());

test("the package exports exactly the documented names", () => {
  assert.deepEqual(Object.keys(rustleaks).sort(), [...EXPORTS].sort());
  assert.equal(rustleaks.version, packageVersion);
});

test("builtinRulesSha256 is the digest of the built-in rule files", () => {
  // The digest as rustleaks-core defines it: the text of each built-in rule
  // file in load order, each followed by a zero byte.
  const files = new Map(runfiles("RUSTLEAKS_TEST_RULE_FILES").map((file) => [path.basename(file), file]));
  const digest = crypto.createHash("sha256");
  for (const name of ["gitleaks.toml", "rustleaks-extra-v1.toml", "rustleaks-providers-v1.toml", "rustleaks-connections-v1.toml"]) {
    const file = files.get(name);
    assert.ok(file, `${name} is in the runfiles`);
    digest.update(fs.readFileSync(file));
    digest.update(Buffer.from([0]));
  }
  assert.equal(rustleaks.builtinRulesSha256(), digest.digest("hex"));
});

test("an engine has the documented defaults", async () => {
  const engine = await createEngine();
  try {
    assert.equal(engine.workers, Math.min(os.availableParallelism(), 4, 12));
    assert.equal(engine.maxInputBytes, 10_000_000);
    assert.equal(engine.closed, false);
    assert.ok(engine.rules.length > 200);
    assert.ok(Object.isFrozen(engine.rules));
    const aws = engine.rules.find((rule) => rule.id === "aws-access-token");
    assert.deepEqual(Object.keys(aws), ["id", "description", "tags", "keywords"]);
    assert.ok(aws.keywords.length > 0);
    assert.ok(Object.isFrozen(aws) && Object.isFrozen(aws.keywords));
    assert.equal((await engine.scanText(`key = ${awsKey()}\n`)).findings[0].ruleId, "aws-access-token");
  } finally {
    await engine.close();
  }
  assert.equal(engine.closed, true);
});

test("decoding is off by default, as in Go and Python", async () => {
  // "id: MARK-ABCD okay" in base64.
  const encoded = "aWQ6IE1BUkstQUJDRCBva2F5\n";
  assert.deepEqual((await marker.scanText(encoded)).findings, []);
  const [finding] = (await marker.scanText(encoded, { decodeDepth: 1 })).findings;
  assert.equal(finding.secret, "ABCD");
  assert.equal(finding.secretRange, null);
  assert.ok(finding.tags.includes("decoded:base64"));
});

test("a rule config lists its rules", () => {
  assert.deepEqual(
    marker.rules.map((rule) => ({ ...rule })),
    [{ id: "example-marker", description: "A synthetic marker", tags: ["synthetic"], keywords: ["mark-"] }],
  );
});

test("an empty config finds nothing, and a required rule stays without findings", async () => {
  const empty = await createEngine({ config: "" });
  assert.deepEqual(empty.rules, []);
  assert.deepEqual((await empty.scanText("MARK-ABCD")).findings, []);
  await empty.close();
  const config = `${markerConfig}[[rules.required]]\nid = "example-near"\n\n[[rules]]\nid = "example-near"\nregex = '''NEAR-[A-Z]{4}'''\n`;
  const engine = await createEngine({ config, rules: ["example-marker"] });
  assert.deepEqual(
    engine.rules.map((rule) => rule.id),
    ["example-marker"],
  );
  const { findings } = await engine.scanText("MARK-ABCD\nNEAR-EFGH\n");
  assert.deepEqual(
    findings.map((finding) => finding.ruleId),
    ["example-marker"],
  );
  assert.deepEqual((await engine.scanText("MARK-ABCD\n")).findings, []);
  await engine.close();
});

test("every Promise method rejects and never throws", async () => {
  const calls = [
    () => createEngine(null),
    () => createEngine(1),
    () => createEngine({ unknown: 1 }),
    () => marker.scanText(1),
    () => marker.scanText("x", null),
    () => marker.scanBytes("x"),
    () => marker.scanBytes(new Uint16Array(2)),
    () => marker.scanText.call(undefined, "x"),
    () => marker.scanBytes.call({}, new Uint8Array(1)),
    () => marker.close.call({}),
    () => marker[Symbol.asyncDispose].call(undefined),
  ];
  // An object made from the engine prototype passes instanceof but is not
  // an engine.
  const lookalike = Object.create(Object.getPrototypeOf(marker));
  assert.ok(lookalike instanceof Object.getPrototypeOf(marker).constructor);
  calls.push(
    () => marker.scanText.call(lookalike, "x"),
    () => marker.scanBytes.call(lookalike, new Uint8Array(1)),
    () => marker.close.call(lookalike),
    () => marker[Symbol.asyncDispose].call(lookalike),
  );
  for (const call of calls) {
    const promise = call();
    assert.ok(promise instanceof Promise, String(call));
    const error = await rejection(promise);
    assert.ok(error instanceof TypeError, `${call}: ${error}`);
  }
});

test("bad engine options reject with TypeError or RangeError that names the option", async () => {
  /** @type {[object, ErrorConstructor, string][]} */
  const cases = [
    [{ config: 1 }, TypeError, "config"],
    [{ config: null }, TypeError, "config"],
    [{ rules: "aws-access-token" }, TypeError, "rules"],
    [{ rules: [1] }, TypeError, "rules[0]"],
    [{ rules: [] }, RangeError, "rules"],
    [{ ignoreFiles: "a:b:1" }, TypeError, "ignoreFiles"],
    [{ ignoreFiles: null }, TypeError, "ignoreFiles"],
    [{ ignoreFiles: ["a:b:1", 1] }, TypeError, "ignoreFiles[1]"],
    [{ ignoreFiles: [new Uint16Array(1)] }, TypeError, "ignoreFiles[0]"],
    [{ baseline: 1 }, TypeError, "baseline"],
    [{ baseline: null }, TypeError, "baseline"],
    [{ workers: 0 }, RangeError, "workers"],
    [{ workers: 1.5 }, RangeError, "workers"],
    [{ workers: "2" }, TypeError, "workers"],
    [{ workers: 257 }, RangeError, "workers"],
    [{ maxInputBytes: -1 }, RangeError, "maxInputBytes"],
    [{ maxInputBytes: Number.NaN }, RangeError, "maxInputBytes"],
    [{ maxInputBytes: 2 ** 53 }, RangeError, "maxInputBytes"],
    [{ maxResultBytes: "1" }, TypeError, "maxResultBytes"],
    [{ maxResultBytes: 0 }, RangeError, "maxResultBytes must be at least 160"],
    [{ maxResultBytes: 159 }, RangeError, "maxResultBytes must be at least 160"],
    [{ maxQueuedBytes: -Infinity }, RangeError, "maxQueuedBytes"],
    [{ decodeDepth: -1 }, RangeError, "decodeDepth"],
    [{ decodeDepth: Infinity }, RangeError, "decodeDepth"],
    [{ base64Mode: "url" }, RangeError, "base64Mode"],
    [{ base64Mode: 1 }, TypeError, "base64Mode"],
    [{ redaction: 101 }, RangeError, "redaction"],
    [{ redaction: 50.5 }, RangeError, "redaction"],
    [{ allowComments: 1 }, TypeError, "allowComments"],
    [{ allowComments: null }, TypeError, "allowComments"],
    [{ budget: null }, TypeError, "budget"],
    [{ budget: [] }, TypeError, "budget"],
    [{ budget: { records: 1 } }, TypeError, "records"],
    [{ budget: { workUnits: -1 } }, RangeError, "budget.workUnits"],
    [{ budget: { workUnits: 1n } }, TypeError, "budget.workUnits"],
    [{ timeoutMs: 1 }, TypeError, "timeoutMs"],
  ];
  for (const [options, type, name] of cases) {
    const error = await rejection(createEngine(options));
    assert.ok(error instanceof type, `${name}: ${error}`);
    assert.ok(error.message.includes(name), `${error.message} names ${name}`);
  }
});

test("a workers value above the thread pool size is rejected", async () => {
  // The pool has 4 threads unless UV_THREADPOOL_SIZE says otherwise; the
  // pool test covers other sizes.
  assert.equal(process.env.UV_THREADPOOL_SIZE, undefined);
  const error = await rejection(createEngine({ config: markerConfig, workers: 5 }));
  assert.ok(error instanceof RangeError);
  assert.match(error.message, /workers is 5, more than 4, the size of Node's thread pool; set UV_THREADPOOL_SIZE/);
  const engine = await createEngine({ config: markerConfig, workers: 4 });
  assert.equal(engine.workers, 4);
  await engine.close();
});

test("bad scan options reject with TypeError or RangeError that names the option", async () => {
  /** @type {[object, ErrorConstructor, string][]} */
  const cases = [
    [{ path: 1 }, TypeError, "path"],
    [{ path: null }, TypeError, "path"],
    [{ path: new Uint16Array(1) }, TypeError, "path"],
    [{ signal: {} }, TypeError, "signal"],
    [{ timeoutMs: 0 }, RangeError, "timeoutMs"],
    [{ timeoutMs: 2 ** 31 }, RangeError, "timeoutMs"],
    [{ timeoutMs: 1.5 }, RangeError, "timeoutMs"],
    [{ timeoutMs: "1" }, TypeError, "timeoutMs"],
    [{ redaction: -1 }, RangeError, "redaction"],
    [{ budget: { findingRecords: "1" } }, TypeError, "budget.findingRecords"],
    [{ workers: 1 }, TypeError, "workers"],
    [{ config: "" }, TypeError, "config"],
  ];
  for (const [options, type, name] of cases) {
    for (const scan of [() => marker.scanText("x", options), () => marker.scanBytes(new Uint8Array(1), options)]) {
      const error = await rejection(scan());
      assert.ok(error instanceof type, `${name}: ${error}`);
      assert.ok(error.message.includes(name), `${error.message} names ${name}`);
    }
  }
});

test("Infinity turns a limit off and undefined keeps the value", async () => {
  const engine = await createEngine({
    config: markerConfig,
    maxInputBytes: Infinity,
    maxResultBytes: Infinity,
    maxQueuedBytes: Infinity,
    budget: { decodedBytes: Infinity, findingRecords: undefined },
    decodeDepth: undefined,
  });
  assert.equal(engine.maxInputBytes, Infinity);
  const { findings } = await engine.scanText("MARK-ABCD", { budget: { workUnits: Infinity }, path: undefined, signal: undefined });
  assert.equal(findings.length, 1);
  await engine.close();
});

test("more than 4,096 rule IDs is a rule selection error", async () => {
  const rules = Array.from({ length: 4097 }, () => "example-marker");
  const error = await rejection(createEngine({ config: markerConfig, rules }));
  assert.ok(error instanceof rustleaks.ConfigError);
  assert.equal(error.kind, "ruleSelection");
  const unknown = await rejection(createEngine({ config: markerConfig, rules: ["example-marker", "no-such-rule"] }));
  assert.equal(unknown.kind, "ruleSelection");
  assert.match(unknown.message, /no-such-rule/);
  const config = await rejection(createEngine({ config: "[[rules]]\nid = 1\n" }));
  assert.equal(config.kind, "config");
  assert.equal(config.code, "ERR_RUSTLEAKS_CONFIG");
});

test("a lone surrogate in each string field rejects with its field and index", async () => {
  for (const lone of ["\ud800", "\udc00"]) {
    const text = `ab${lone}c`;
    /** @type {[() => Promise<unknown>, string][]} */
    const cases = [
      [() => marker.scanText(text), "input"],
      [() => marker.scanText("x", { path: text }), "path"],
      [() => marker.scanBytes(new Uint8Array(1), { path: text }), "path"],
      [() => createEngine({ config: `# ${text}` }), "config"],
      [() => createEngine({ config: markerConfig, rules: ["example-marker", text] }), "rules[1]"],
      [() => createEngine({ config: markerConfig, ignoreFiles: ["a:b:1", text] }), "ignoreFiles[1]"],
      [() => createEngine({ config: markerConfig, baseline: text }), "baseline"],
    ];
    for (const [call, field] of cases) {
      const error = await rejection(call());
      assert.ok(error instanceof rustleaks.TextEncodingError, `${field}: ${error}`);
      assert.equal(error.code, "ERR_RUSTLEAKS_TEXT_ENCODING");
      assert.equal(error.field, field);
      assert.equal(error.index, field === "config" ? 4 : 2);
      assert.ok(!error.message.includes("ab"), error.message);
    }
  }
  // A surrogate pair is one character and encodes.
  const { findings } = await marker.scanText("😀 MARK-ABCD");
  assert.deepEqual(findings[0].secretRange, [10, 14]);
});

test("the checks run in order: types and encoding, size, closed, aborted, then admission", async () => {
  const engine = await createEngine({ config: markerConfig, workers: 1, maxInputBytes: 4, maxQueuedBytes: 0 });
  const aborted = AbortSignal.abort();
  // The first scan holds the only worker until its completion callback,
  // which cannot run while this function runs synchronously.
  const running = engine.scanText("x");
  const busy = rejection(engine.scanBytes(new Uint8Array(1)));
  const cancelled = rejection(engine.scanBytes(new Uint8Array(1), { signal: aborted }));
  const tooLarge = rejection(engine.scanText("12345", { signal: aborted }));
  const typeFirst = rejection(engine.scanText("12345", { signal: aborted, timeoutMs: 0 }));
  const encodingFirst = rejection(engine.scanText("12345\ud800", { signal: aborted }));
  assert.ok((await busy) instanceof rustleaks.BusyError);
  assert.equal((await busy).code, "ERR_RUSTLEAKS_BUSY");
  assert.ok((await cancelled) instanceof rustleaks.ScanCancelledError);
  assert.ok((await tooLarge) instanceof rustleaks.InputTooLargeError);
  assert.ok((await typeFirst) instanceof RangeError);
  assert.ok((await encodingFirst) instanceof rustleaks.TextEncodingError);
  await running;
  const closing = engine.close();
  assert.ok((await rejection(engine.scanText("12345"))) instanceof rustleaks.InputTooLargeError);
  assert.ok((await rejection(engine.scanText("1", { signal: aborted }))) instanceof rustleaks.ClosedError);
  assert.ok((await rejection(engine.scanText(1))) instanceof TypeError);
  await closing;
});

test("the input limit is inclusive and counts UTF-8 bytes", async () => {
  const engine = await createEngine({ config: markerConfig, maxInputBytes: 10 });
  assert.equal((await engine.scanText("MARK-ABCD")).findings.length, 1);
  assert.equal((await engine.scanBytes(Buffer.from("MARK-ABCD\n"))).findings.length, 1);
  for (const scan of [() => engine.scanBytes(new Uint8Array(11)), () => engine.scanText("MARK-ABCDé")]) {
    const error = await rejection(scan());
    assert.ok(error instanceof rustleaks.InputTooLargeError);
    assert.deepEqual([error.size, error.limit, error.code], [11, 10, "ERR_RUSTLEAKS_INPUT_TOO_LARGE"]);
    assert.equal(error.message, "input is 11 bytes, more than the limit of 10 bytes");
  }
  // Ten characters, twenty bytes.
  assert.equal((await rejection(engine.scanText("é".repeat(10)))).size, 20);
  await engine.close();
});

test("bytes scan exactly, with NUL and invalid UTF-8, from a pooled Buffer", async () => {
  const input = Buffer.concat([Buffer.from([0x00, 0xff]), Buffer.from("MARK-ABCD"), Buffer.from([0xfe, 0x0a])]);
  const [finding] = (await marker.scanBytes(input)).findings;
  assert.deepEqual(finding.secretRange, [7, 11]);
  assert.deepEqual(finding.lineBytes(), new Uint8Array([0x00, 0xff, ...Buffer.from("MARK-ABCD"), 0xfe]));
  assert.equal(finding.line, "\u0000�MARK-ABCD�");
  // A small Buffer is a view into Node's shared pool, at an offset.
  const pooled = Buffer.from("x MARK-WXYZ");
  assert.ok(pooled.byteOffset > 0 || pooled.buffer.byteLength > pooled.length);
  const [fromPool] = (await marker.scanBytes(pooled)).findings;
  assert.equal(fromPool.secret, "WXYZ");
  assert.deepEqual(fromPool.secretRange, [7, 11]);
});

test("bytes are copied at the call, so a later change does not reach the scan", async () => {
  const input = Buffer.from("MARK-ABCD\n");
  const scan = marker.scanBytes(input);
  input.fill(0x20);
  assert.equal((await scan).findings[0].secret, "ABCD");
  // The same holds for a scan that waits for a worker.
  const engine = await createEngine({ config: markerConfig, workers: 1 });
  const first = engine.scanText("x");
  const waiting = Buffer.from("MARK-EFGH\n");
  const later = engine.scanBytes(waiting);
  waiting.fill(0x20);
  await first;
  assert.equal((await later).findings[0].secret, "EFGH");
  await engine.close();
});

test("detached, shared and resizable buffers are rejected", async () => {
  const detached = new Uint8Array(8);
  structuredClone(detached.buffer, { transfer: [detached.buffer] });
  const views = {
    detached,
    shared: new Uint8Array(new SharedArrayBuffer(8)),
    growable: new Uint8Array(new SharedArrayBuffer(8, { maxByteLength: 16 })),
    resizable: new Uint8Array(new ArrayBuffer(8, { maxByteLength: 16 })),
  };
  for (const [name, view] of Object.entries(views)) {
    for (const [call, field] of /** @type {[() => Promise<unknown>, string][]} */ ([
      [() => marker.scanBytes(view), "input"],
      [() => marker.scanText("x", { path: view }), "path"],
      [() => createEngine({ config: view }), "config"],
    ])) {
      const error = await rejection(call());
      assert.ok(error instanceof TypeError, `${name} ${field}: ${error}`);
      assert.ok(error.message.startsWith(field), error.message);
    }
  }
  // A subclass that lies about its buffer is checked through the intrinsic getters.
  class Lying extends Uint8Array {
    get buffer() {
      return new ArrayBuffer(1);
    }
  }
  // The lib types of a Uint8Array subclass take no SharedArrayBuffer.
  const lying = new Lying(/** @type {any} */ (new SharedArrayBuffer(4)));
  assert.ok((await rejection(marker.scanBytes(lying))) instanceof TypeError);
});

test("options can be getters or a Proxy, and each is read once", async () => {
  const reads = new Map();
  const getters = {};
  for (const [name, value] of /** @type {[string, unknown][]} */ ([
    ["path", "a.env"],
    ["allowComments", false],
    ["redaction", 100],
  ])) {
    Object.defineProperty(getters, name, {
      enumerable: true,
      get() {
        reads.set(name, (reads.get(name) ?? 0) + 1);
        return value;
      },
    });
  }
  const [finding] = (await marker.scanText("MARK-ABCD # rustleaks:allow\n", getters)).findings;
  assert.equal(finding.path, "a.env");
  assert.equal(finding.secret, "REDACTED");
  assert.deepEqual(Object.fromEntries(reads), { path: 1, allowComments: 1, redaction: 1 });
  const proxy = new Proxy(
    { budget: { findingRecords: 0 } },
    {
      get(target, key, receiver) {
        reads.set(`proxy ${String(key)}`, (reads.get(`proxy ${String(key)}`) ?? 0) + 1);
        return Reflect.get(target, key, receiver);
      },
    },
  );
  const error = await rejection(marker.scanText("MARK-ABCD", proxy));
  assert.ok(error instanceof rustleaks.BudgetExceededError);
  assert.equal(reads.get("proxy budget"), 1);
});

test("only own option properties are read, so inherited keys change nothing", async () => {
  // Options inherited from a prototype, and from Object.prototype itself.
  const inherited = Object.create({ redaction: 100, budget: { findingRecords: 0 } });
  const [finding] = (await marker.scanText("MARK-ABCD", inherited)).findings;
  assert.equal(finding.secret, "ABCD");
  let scans;
  let build;
  const prototype = /** @type {Record<string, unknown>} */ (Object.prototype);
  prototype.allowComments = false;
  try {
    // Each call reads its options before it returns.
    scans = [marker.scanText("MARK-ABCD # rustleaks:allow\n", {}), marker.scanText("MARK-ABCD # rustleaks:allow\n")];
    build = createEngine({ config: markerConfig, budget: {} });
  } finally {
    delete prototype.allowComments;
  }
  for (const scan of scans) {
    assert.deepEqual((await scan).findings, []);
  }
  const engine = await build;
  assert.deepEqual((await engine.scanText("MARK-ABCD # rustleaks:allow\n")).findings, []);
  await engine.close();
});

test("an option getter that detaches the input rejects instead of scanning no bytes", async () => {
  const input = Buffer.from("MARK-ABCD");
  const bytes = new Uint8Array(input.buffer.slice(input.byteOffset, input.byteOffset + input.length));
  const options = {
    get path() {
      bytes.buffer.transfer();
      return undefined;
    },
  };
  const error = await rejection(marker.scanBytes(bytes, options));
  assert.ok(error instanceof TypeError, String(error));
  assert.equal(error.message, "input is a view on a detached ArrayBuffer");
});

test("ignore files and a baseline leave out the findings they name", async () => {
  const input = "MARK-ABCD\nMARK-EFGH\nMARK-IJKL\n";
  const lines = async (options, scan = {}) => {
    const engine = await createEngine({ config: markerConfig, ...options });
    try {
      const { findings } = await engine.scanText(input, { path: "app/.env", ...scan });
      return findings.map((finding) => finding.startLine);
    } finally {
      await engine.close();
    }
  };
  // Strings and bytes both work, and the files add up.
  const ignores = ["app/.env:example-marker:1\n", new TextEncoder().encode("app/.env:example-marker:3")];
  assert.deepEqual(await lines({ ignoreFiles: ignores }), [2]);
  assert.deepEqual(await lines({ ignoreFiles: [] }), [1, 2, 3]);
  // The ignore files are copied when createEngine is called.
  const bytes = new TextEncoder().encode("app/.env:example-marker:2");
  const building = createEngine({ config: markerConfig, ignoreFiles: [bytes] });
  bytes.fill(0);
  const copied = await building;
  assert.deepEqual((await copied.scanText(input, { path: "app/.env" })).findings.map((finding) => finding.startLine), [1, 3]);
  await copied.close();

  const entry = (line, secret) =>
    JSON.stringify({
      RuleID: "example-marker",
      Description: "A synthetic marker",
      StartLine: line,
      EndLine: line,
      StartColumn: line === 1 ? 1 : 2,
      EndColumn: line === 1 ? 9 : 10,
      Match: `MARK-${secret}`,
      Secret: secret,
      File: "app/.env",
      Commit: "",
      Entropy: 2,
      Author: "",
      Email: "",
      Date: "",
      Message: "",
    });
  const report = `[${entry(1, "ABCD")}, ${entry(2, "WXYZ")}]`;
  assert.deepEqual(await lines({ baseline: report }), [2, 3]);
  assert.deepEqual(await lines({ baseline: new TextEncoder().encode(report) }), [2, 3]);
  // With redaction the match and the secret are not compared, for the
  // engine option and for a scan option.
  assert.deepEqual(await lines({ baseline: report, redaction: 100 }), [3]);
  assert.deepEqual(await lines({ baseline: report }, { redaction: 50 }), [3]);
  assert.deepEqual(await lines({ baseline: report, redaction: 100 }, { redaction: 0 }), [2, 3]);

  // A report that does not parse is a config error that quotes nothing.
  const error = await rejection(createEngine({ config: markerConfig, baseline: '[{"Secret": "SYNTHETICVALUE"' }));
  assert.ok(error instanceof rustleaks.ConfigError, String(error));
  assert.equal(error.kind, "config");
  assert.match(error.message, /the baseline is not a JSON report: the error is at line 1 column \d+/);
  assert.ok(!error.message.includes("SYNTHETIC"), "the message quotes the report");
});

test("a finding gives its fingerprint, as bytes for a byte path", async () => {
  const text = await marker.scanText("x\nMARK-ABCD", { path: "dir/app.env" });
  assert.equal(text.findings[0].fingerprint, "dir/app.env:example-marker:2");
  const none = await marker.scanText("MARK-ABCD");
  assert.equal(none.findings[0].fingerprint, ":example-marker:1");
  const path = Uint8Array.of(0x64, 0xff, 0x2f, 0x61);
  const bytes = await marker.scanText("MARK-ABCD", { path });
  const fingerprint = bytes.findings[0].fingerprint;
  assert.ok(fingerprint instanceof Uint8Array);
  assert.deepEqual(Buffer.from(fingerprint), Buffer.concat([Buffer.from(path), Buffer.from(":example-marker:1")]));
});

test("a byte path reaches path rules and findings carry a copy of it", async () => {
  const engine = await createEngine({ rules: ["pkcs12-file"] });
  // A file name that is not UTF-8.
  const name = Buffer.concat([Buffer.from("certs/"), Buffer.from([0xff]), Buffer.from(".p12")]);
  const { findings } = await engine.scanBytes(new Uint8Array(0), { path: name });
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.ok(finding.path instanceof Uint8Array);
  assert.notEqual(finding.path, name);
  assert.deepEqual(Buffer.from(finding.path), name);
  assert.deepEqual([finding.startLine, finding.startColumn, finding.secretRange], [0, 0, null]);
  name.fill(0);
  assert.equal(finding.path[0], "c".charCodeAt(0));
  await engine.close();
  // Findings of one scan share one copy.
  const two = (await marker.scanText("MARK-ABCD MARK-EFGH", { path: Buffer.from("a") })).findings;
  assert.equal(two[0].path, two[1].path);
});

test("an empty path is no path, and the limit is 32,768 bytes", async () => {
  for (const path of ["", new Uint8Array(0), undefined]) {
    const [finding] = (await marker.scanText("MARK-ABCD", { path })).findings;
    assert.equal(finding.path, undefined);
    assert.ok(Object.hasOwn(finding, "path"));
  }
  assert.equal((await marker.scanText("MARK-ABCD", { path: "p".repeat(32_768) })).findings[0].path.length, 32_768);
  assert.equal((await marker.scanText("MARK-ABCD", { path: new Uint8Array(32_768) })).findings.length, 1);
  for (const [path, size] of [
    ["p".repeat(32_769), 32_769],
    ["é".repeat(16_385), 32_770],
    [new Uint8Array(32_769), 32_769],
  ]) {
    const error = await rejection(marker.scanText("x", { path }));
    assert.ok(error instanceof RangeError);
    assert.equal(error.message, `the path is ${size} bytes, more than the limit of 32768 bytes`);
  }
});

test("errors have their classes, codes and names, and public constructors", () => {
  const usage = { decodedBytes: 0, workUnits: 1, findingRecords: 2, findingPayloadBytes: 3, collectedSpans: 4, normalizationBytes: 5 };
  /** @type {[Error & { code: string, termination?: string }, string, string][]} */
  const errors = [
    [new rustleaks.ConfigError("m", { kind: "config" }), "ERR_RUSTLEAKS_CONFIG", "ConfigError"],
    [new rustleaks.InputTooLargeError("m", { size: 2, limit: 1 }), "ERR_RUSTLEAKS_INPUT_TOO_LARGE", "InputTooLargeError"],
    [new rustleaks.ResultTooLargeError("m", { limit: 1, usage }), "ERR_RUSTLEAKS_RESULT_TOO_LARGE", "ResultTooLargeError"],
    [new rustleaks.BusyError("m"), "ERR_RUSTLEAKS_BUSY", "BusyError"],
    [new rustleaks.ClosedError("m"), "ERR_RUSTLEAKS_CLOSED", "ClosedError"],
    [new rustleaks.TextEncodingError("m", { field: "path", index: 0 }), "ERR_RUSTLEAKS_TEXT_ENCODING", "TextEncodingError"],
    [new rustleaks.LibraryError("m", { kind: "load", cause: 1 }), "ERR_RUSTLEAKS_LIBRARY", "LibraryError"],
    [new rustleaks.IncompleteScanError("m", { usage }), "ERR_RUSTLEAKS_INCOMPLETE", "IncompleteScanError"],
    [new rustleaks.ScanCancelledError("m", { usage, cause: "why" }), "ERR_RUSTLEAKS_CANCELLED", "AbortError"],
    [new rustleaks.ScanTimeoutError("m", { usage }), "ERR_RUSTLEAKS_TIMEOUT", "TimeoutError"],
    [
      new rustleaks.BudgetExceededError("m", { usage, budget: "workUnits", limit: 1, consumed: 1, requested: 1 }),
      "ERR_RUSTLEAKS_BUDGET",
      "BudgetExceededError",
    ],
  ];
  for (const [error, code, name] of errors) {
    assert.ok(error instanceof rustleaks.RustleaksError && error instanceof Error, name);
    assert.ok(rustleaks.isRustleaksError(error));
    assert.equal(error.code, code);
    assert.equal(error.name, name);
    assert.ok(!Object.hasOwn(error, "name"));
    assert.equal(error.message, "m");
  }
  assert.equal(errors[6][0].cause, 1);
  assert.equal(errors[8][0].cause, "why");
  assert.deepEqual(
    errors.slice(7).map(([error]) => error.termination),
    ["other", "cancelled", "timeout", "budget"],
  );
  for (const [error] of errors.slice(8)) {
    assert.ok(error instanceof rustleaks.IncompleteScanError);
  }
  // The code and termination come from the class, never from arguments.
  const base = new rustleaks.RustleaksError("m", { cause: "why" });
  assert.deepEqual([base.code, base.name, base.cause], ["ERR_RUSTLEAKS", "RustleaksError", "why"]);
  assert.equal(new rustleaks.RustleaksError("m", "ERR_RUSTLEAKS_BUSY").code, "ERR_RUSTLEAKS");
  const other = new rustleaks.IncompleteScanError("m", { usage }, "ERR_RUSTLEAKS_BUDGET", "budget");
  assert.deepEqual([other.code, other.termination], ["ERR_RUSTLEAKS_INCOMPLETE", "other"]);
  // A subclass of a program gets the values of the nearest class of the package.
  class Late extends rustleaks.ScanTimeoutError {
    /** @param {...unknown} args */
    constructor(...args) {
      super(...args);
    }
  }
  const late = new Late("m", { usage });
  assert.deepEqual([late.code, late.termination, late.name], ["ERR_RUSTLEAKS_TIMEOUT", "timeout", "TimeoutError"]);
  assert.ok(Object.hasOwn(late, "code"));
  assert.ok(!rustleaks.isRustleaksError(new Error("m")));
  assert.ok(!rustleaks.isRustleaksError({ code: "ERR_RUSTLEAKS_BUSY" }));
  assert.ok(!rustleaks.isRustleaksError(null));
});

test("scan options override the engine's detection options for one scan", async () => {
  const engine = await createEngine({ config: markerConfig, allowComments: false });
  const line = "token: MARK-ABCD  # rustleaks:allow\n";
  assert.equal((await engine.scanText(line)).findings.length, 1);
  assert.deepEqual((await engine.scanText(line, { allowComments: true })).findings, []);
  const [redacted] = (await engine.scanText("token: MARK-ABCD\n", { redaction: 100 })).findings;
  assert.equal(redacted.secret, "REDACTED");
  assert.equal(redacted.match, "MARK-REDACTED");
  assert.equal((await engine.scanText(line)).findings[0].secret, "ABCD");
  await engine.close();
});

test("a budget that runs out rejects with its details and usage", async () => {
  const engine = await createEngine({ config: markerConfig, budget: { findingRecords: 1 } });
  const input = "MARK-ABCD\nMARK-EFGH\n";
  const error = await rejection(engine.scanText(input));
  assert.ok(error instanceof rustleaks.BudgetExceededError);
  assert.equal(error.code, "ERR_RUSTLEAKS_BUDGET");
  assert.equal(error.termination, "budget");
  assert.deepEqual([error.budget, error.limit, error.consumed, error.requested], ["findingRecords", 1, 1, 1]);
  assert.equal(error.usage.findingRecords, 1);
  assert.ok(Object.isFrozen(error.usage));
  // A scan override lifts the engine's budget for one scan.
  const { findings, usage } = await engine.scanText(input, { budget: { findingRecords: 2 } });
  assert.equal(findings.length, 2);
  assert.equal(usage.findingRecords, 2);
  assert.ok(usage.workUnits > 0);
  await engine.close();
});

test("a result over maxResultBytes rejects with its limit and usage", async () => {
  const engine = await createEngine({ config: markerConfig, maxResultBytes: 200 });
  const error = await rejection(engine.scanText("MARK-ABCD MARK-EFGH MARK-IJKL"));
  assert.ok(error instanceof rustleaks.ResultTooLargeError);
  assert.equal(error.limit, 200);
  assert.equal(error.usage.findingRecords, 3);
  assert.match(error.message, /more than the engine's maxResultBytes of 200/);
  // An empty result fits.
  assert.deepEqual((await engine.scanText("nothing")).findings, []);
  await engine.close();
  // The limit covers the whole buffer: at the 160-byte header, only an
  // empty result fits.
  const smallest = await createEngine({ config: markerConfig, maxResultBytes: 160 });
  assert.deepEqual((await smallest.scanText("nothing")).findings, []);
  const tooLarge = await rejection(smallest.scanText("MARK-ABCD"));
  assert.ok(tooLarge instanceof rustleaks.ResultTooLargeError);
  assert.equal(tooLarge.limit, 160);
  await smallest.close();
});

test("await using closes the engine", async () => {
  let kept;
  {
    await using engine = await createEngine({ config: markerConfig });
    kept = engine;
  }
  assert.equal(kept.closed, true);
  assert.ok((await rejection(kept.scanText("x"))) instanceof rustleaks.ClosedError);
});

/** @typedef {{ secretRange: [number, number] | null, startLine: number, startColumn: number, endLine: number, endColumn: number, required?: Position[] }} Position */

/**
 * A finding position for redactText with an exact secret range on line 1.
 * @param {number} start
 * @param {number} end
 * @returns {Position}
 */
function exact(start, end) {
  return { secretRange: [start, end], startLine: 1, startColumn: start + 1, endLine: 1, endColumn: end };
}

/**
 * A finding position for redactText without a secret range, as in decoded text.
 * @param {number} startLine
 * @param {number} startColumn
 * @param {number} endLine
 * @param {number} endColumn
 * @returns {Position}
 */
function located(startLine, startColumn, endLine, endColumn) {
  return { secretRange: null, startLine, startColumn, endLine, endColumn };
}

test("redactText masks ranges and locations as the Rust helper does", () => {
  const { redactText } = rustleaks;
  /** @type {[name: string, text: string, findings: Position[], percent: number, want: string][]} */
  const cases = [
    ["no findings", "abc\n", [], 100, "abc\n"],
    ["one range", "key ABCDEF end", [exact(4, 10)], 100, "key REDACTED end"],
    ["percent 1", "key ABCDEF end", [exact(4, 10)], 1, "key ABCDEF... end"],
    ["2.5 rounds to 2", "ABCDE", [exact(0, 5)], 50, "AB..."],
    ["3.5 rounds to 4", "ABCDEFG", [exact(0, 7)], 50, "ABCD..."],
    ["touching", "aaBBCCdd", [exact(4, 6), exact(2, 4)], 100, "aaREDACTEDdd"],
    ["short before long", "k=AAAA123456BBBB12345678901234567890123456\n", [exact(12, 42), exact(2, 12)], 50, "k=AAAA1...\n"],
    ["partly overlapping", "xFRONT123456BACKx", [exact(1, 12), exact(6, 16)], 50, "xFRONT...x"],
    ["same start", "aaBBCCdd", [exact(2, 6), exact(2, 4)], 50, "aa...dd"],
    ["empty range", "abcd", [exact(2, 2)], 100, "abcd"],
    ["empty range in a character", "v=Séx", [exact(4, 4)], 100, "v=Séx"],
    ["past the end", "abcd", [exact(2, 40)], 100, "abREDACTED"],
    ["outside", "abcd", [exact(10, 20)], 100, "abcd"],
    ["widened", "v=Séééééx", [exact(4, 12)], 100, "v=SREDACTEDx"],
    ["whole characters kept", "v=Séééééx", [exact(2, 13)], 50, "v=Séé...x"],
    ["location", "v=ENCODED end", [located(1, 3, 1, 9)], 50, "v=REDACTED end"],
    ["later line", "first\nv=ENCODED end\r\n", [located(2, 4, 2, 10)], 50, "first\nv=REDACTED end\r\n"],
    ["end column 0", "first\nv=ENCODED", [located(2, 4, 2, 0)], 100, "first\nv=REDACTED"],
    ["two lines", "ab\ncd\nef", [located(1, 2, 2, 2)], 100, "aREDACTEDd\nef"],
    ["range in a location", "v=ENCODED end", [located(1, 3, 1, 9), exact(4, 6)], 50, "v=REDACTED end"],
    ["outside the line", "one\ntwo\nthree\n", [located(2, 40, 2, 50)], 50, "one\nREDACTED\nthree\n"],
    ["lines", "one\ntwo\nthree\n", [located(1, 0, 2, 0)], 100, "REDACTED\nthree\n"],
    ["carriage return", "one\r\ntwo", [located(1, 0, 1, 0)], 100, "REDACTED\r\ntwo"],
    ["end line first", "one\ntwo\n", [located(2, 0, 1, 0)], 100, "one\nREDACTED\n"],
    ["line past the input", "one\n", [located(3, 1, 3, 2)], 100, "one\n"],
    ["empty line", "one\n\ntwo", [located(2, 0, 2, 0)], 100, "one\n\ntwo"],
    ["path only", "one\n", [located(0, 0, 0, 0)], 100, "one\n"],
    ["required range", "key ABCD aux WXYZ", [{ ...exact(4, 8), required: [exact(13, 17)] }], 100, "key REDACTED aux REDACTED"],
    ["required range at 50", "key ABCD aux WXYZ", [{ ...exact(4, 8), required: [exact(13, 17)] }], 50, "key AB... aux WX..."],
    ["required location", "v=ENCODED end", [{ ...exact(10, 13), required: [located(1, 3, 1, 9)] }], 50, "v=REDACTED en..."],
    ["required path only", "one\n", [{ ...located(0, 0, 0, 0), required: [exact(0, 3)] }], 100, "REDACTED\n"],
    ["no required findings", "key ABCD", [{ ...exact(4, 8), required: [] }], 100, "key REDACTED"],
  ];
  for (const [name, text, findings, percent, want] of cases) {
    // The messages leave the texts out, since they can hold secrets.
    assert.ok(redactText(text, findings, percent) === want, name);
    assert.ok(Buffer.from(redactText(Buffer.from(text), findings, percent)).equals(Buffer.from(want)), `${name} as bytes`);
  }
  // The default percent is 100.
  assert.equal(redactText("abcd", [exact(1, 3)]), "aREDACTEDd");
});

test("redactText takes findings of a scan and gives a new array for bytes", async () => {
  const text = "token: MARK-ABCD\n";
  const { findings } = await marker.scanText(text);
  assert.equal(rustleaks.redactText(text, findings), "token: MARK-REDACTED\n");
  assert.equal(rustleaks.redactText(text, findings.map((finding) => finding.toJSON()), 50), "token: MARK-AB...\n");
  const input = Buffer.from(text);
  const output = rustleaks.redactText(input, []);
  assert.ok(output instanceof Uint8Array && !Buffer.isBuffer(output));
  assert.notEqual(output.buffer, input.buffer);
  assert.deepEqual(Buffer.from(output), input);
});

test("redactText counts UTF-8 bytes and keeps a byte order mark", () => {
  const { redactText } = rustleaks;
  // "é" takes two bytes.
  assert.equal(redactText("é=SECRET;", [exact(3, 9)]), "é=REDACTED;");
  // "éé" is 4 bytes; 75 percent would keep 1, half of a character, so it
  // keeps none.
  assert.equal(redactText("x=éé", [exact(2, 6)], 50), "x=é...");
  assert.equal(redactText("x=éé", [exact(2, 6)], 75), "x=...");
  assert.equal(redactText("\ufeffab", [exact(4, 5)]), "\ufeffaREDACTED");
});

test("redactText rejects bad arguments with TypeError, RangeError or TextEncodingError", () => {
  const { redactText } = rustleaks;
  for (const percent of [-1, 0, 101, 0.5, NaN]) {
    assert.throws(() => redactText("abc", [], percent), { name: "RangeError", message: /^percent must be a whole number from 1 to 100/ });
  }
  for (const percent of [null, "50", true]) {
    assert.throws(() => redactText("abc", [], /** @type {any} */ (percent)), { name: "TypeError", message: /^percent must be a number/ });
  }
  assert.throws(() => redactText(/** @type {any} */ (123), []), { name: "TypeError", message: "text must be a string or a Uint8Array, not a number" });
  assert.throws(() => redactText("abc", /** @type {any} */ ("findings")), { name: "TypeError", message: "findings must be an array, not a string" });
  assert.throws(() => redactText("abc", /** @type {any} */ ([null])), { name: "TypeError", message: "findings[0] must be a finding, not null" });
  assert.throws(() => redactText("abc", /** @type {any} */ ([{ ...exact(0, 1), secretRange: [1] }])), { name: "TypeError", message: /^findings\[0\]\.secretRange must be null or \[start, end\]/ });
  assert.throws(() => redactText("abc", [exact(-1, 2)]), { name: "TypeError", message: /^findings\[0\]\.secretRange\[0\] must be a whole number from 0/ });
  assert.throws(() => redactText("abc", [located(/** @type {any} */ ("1"), 1, 1, 2)]), { name: "TypeError", message: /^findings\[0\]\.startLine must be a whole number from 0/ });
  assert.throws(() => redactText("abc", [located(1, /** @type {any} */ (undefined), 1, 2)]), { name: "TypeError", message: /^findings\[0\]\.startColumn must be a whole number from 0/ });
  assert.throws(() => redactText("abc", /** @type {any} */ ([{ ...exact(0, 1), required: "x" }])), { name: "TypeError", message: "findings[0].required must be an array or undefined, not a string" });
  assert.throws(() => redactText("abc", /** @type {any} */ ([{ ...exact(0, 1), required: [null] }])), { name: "TypeError", message: "findings[0].required[0] must be a finding, not null" });
  assert.throws(() => redactText("abc", [{ ...exact(0, 1), required: [exact(-1, 2)] }]), { name: "TypeError", message: /^findings\[0\]\.required\[0\]\.secretRange\[0\] must be a whole number from 0/ });
  assert.throws(() => redactText("ab\ud800", []), { code: "ERR_RUSTLEAKS_TEXT_ENCODING", field: "text", index: 2 });
});
