"use strict";

// Measures the Node package at quick settings: 1 warmup and 3 runs of each
// case, each case in its own process. Run it in a release configuration:
//
//   bazelisk run --config=release-bindings-macos-aarch64 //bindings/node:perf
//
// It prints, for each case, the median time of the runs, the largest
// event-loop delay seen during them and the peak resident memory of the
// process. Every case runs under the package defaults. It also measures the
// latency of small file reads while every worker scans a large input,
// because scans share Node's thread pool with file reads. The numbers
// describe this machine only.
//
// With RUSTLEAKS_PERF_SMOKE=1, every case runs once on a small input, so a
// test can check that the script still works. Those numbers mean nothing.

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { monitorEventLoopDelay } = require("node:perf_hooks");

const SMOKE = process.env.RUSTLEAKS_PERF_SMOKE === "1";
const WARMUP = SMOKE ? 0 : 1;
const RUNS = SMOKE ? 1 : 3;
// The case names give the full sizes.
const TEN_MB = SMOKE ? 64 * 1024 : 10_000_000;
const SCANS = SMOKE ? 10 : 1000;
const FINDINGS = SMOKE ? 500 : 50_000;
const READS = SMOKE ? 5 : 50;

const CASES = {
  "1 KiB clean, 1,000 scans in sequence": async ({ engine, kib }) => {
    for (let index = 0; index < SCANS; index += 1) {
      await engine.scanText(kib);
    }
  },
  "1 KiB clean, 4,000 scans with 4x workers in flight": async ({ engine, kib }) => {
    let next = 0;
    const lane = async () => {
      while (next < 4 * SCANS) {
        next += 1;
        await engine.scanText(kib);
      }
    };
    await Promise.all(Array.from({ length: engine.workers * 4 }, lane));
  },
  "10 MB clean bytes": async ({ engine, clean }) => {
    await engine.scanBytes(clean);
  },
  "10 MB non-ASCII text": async ({ engine, wide }) => {
    await engine.scanText(wide);
  },
  "50,000 findings on short lines": async ({ marker, shortLines }) => {
    const { findings } = await marker.scanText(shortLines);
    check(findings.length === FINDINGS, findings.length);
  },
  "50,000 findings on one 10 MB line": async ({ marker, oneLine }) => {
    const { findings } = await marker.scanText(oneLine);
    check(findings.length === FINDINGS, findings.length);
    // Reading every line decodes the shared line once.
    check(findings.every((finding) => finding.line.length === oneLine.length), "line");
  },
};

function check(condition, detail) {
  if (!condition) {
    throw new Error(`unexpected result: ${detail}`);
  }
}

/** Clean text: words, numbers and some rule keywords, but no secrets. */
function cleanText(bytes) {
  const words = ["config", "value", "token", "user", "the", "build", "password", "port", "12345", "release", "key", "name"];
  let text = "";
  let seed = 7;
  while (text.length < bytes) {
    let line = "";
    for (let word = 0; word < 8; word += 1) {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      line += `${words[seed % words.length]} `;
    }
    text += `${line.trimEnd()}\n`;
  }
  return text.slice(0, bytes);
}

function inputs() {
  const kib = cleanText(1024);
  const clean = Buffer.from(cleanText(TEN_MB));
  // Two-byte and three-byte characters, about 10 MB of UTF-8.
  const unit = "été 中文 ";
  const wide = unit.repeat(Math.floor(TEN_MB / Buffer.byteLength(unit)));
  const shortLines = "MARK-ABCD\n".repeat(FINDINGS);
  const findings = "MARK-ABCD ".repeat(FINDINGS);
  const oneLine = findings + "x".repeat(TEN_MB - findings.length - 1);
  return { kib, clean, wide, shortLines, oneLine };
}

const markerConfig = "[[rules]]\nid = \"m\"\nregex = '''MARK-([A-Z]{4})'''\nsecretGroup = 1\nkeywords = [\"mark-\"]\n";

async function runCase(name, packageDir, addonPath) {
  require(path.join(packageDir, "loader.js"))._useAddonForTests(require(addonPath));
  const { createEngine } = require(path.join(packageDir, "index.js"));
  const engine = await createEngine();
  const marker = await createEngine({ config: markerConfig });
  const context = { engine, marker, ...inputs() };
  const histogram = monitorEventLoopDelay({ resolution: 1 });
  const times = [];
  for (let run = 0; run < WARMUP + RUNS; run += 1) {
    if (run === WARMUP) {
      histogram.enable();
    }
    const started = performance.now();
    await CASES[name](context);
    if (run >= WARMUP) {
      times.push(performance.now() - started);
    }
  }
  histogram.disable();
  await Promise.all([engine.close(), marker.close()]);
  return { times, maxDelayMs: histogram.max / 1e6, peakRssMiB: process.resourceUsage().maxRSS / 1024 };
}

// Small file reads while every worker of an engine scans 10 MB, against the
// same reads with nothing else on the pool.
async function readLatency(packageDir, addonPath) {
  require(path.join(packageDir, "loader.js"))._useAddonForTests(require(addonPath));
  const { createEngine } = require(path.join(packageDir, "index.js"));
  const engine = await createEngine();
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "rustleaks-perf-")), "small.txt");
  fs.writeFileSync(file, "x".repeat(4096));
  const { clean } = inputs();
  const sample = async (count) => {
    const latencies = [];
    for (let index = 0; index < count; index += 1) {
      const started = performance.now();
      await fs.promises.readFile(file);
      latencies.push(performance.now() - started);
    }
    return latencies;
  };
  /** @type {{ workers: number, idle: number[], busy: number[] }} */
  const results = { workers: engine.workers, idle: [], busy: [] };
  for (let run = 0; run < WARMUP + RUNS; run += 1) {
    const idle = await sample(READS);
    let scanning = true;
    const scans = Promise.all(Array.from({ length: engine.workers }, () => engine.scanBytes(clean))).then(() => {
      scanning = false;
    });
    const busy = [];
    while (scanning) {
      busy.push(...(await sample(1)));
    }
    await scans;
    if (run >= WARMUP) {
      results.idle.push(...idle);
      results.busy.push(...busy);
    }
  }
  await engine.close();
  fs.rmSync(path.dirname(file), { recursive: true, force: true });
  return results;
}

const median = (values) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
};
const fixed = (value) => value.toFixed(value < 10 ? 2 : 1);

function child(args) {
  const result = spawnSync(process.execPath, [__filename, ...args], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (result.status !== 0) {
    throw new Error(`${args[0]} ${args[1] ?? ""} failed:\n${result.stderr}`);
  }
  return JSON.parse(result.stdout);
}

function main() {
  const root = process.env.RUNFILES_DIR || path.dirname(process.cwd());
  const { RUSTLEAKS_PERF_ADDON, RUSTLEAKS_PERF_PACKAGE } = process.env;
  if (!RUSTLEAKS_PERF_ADDON || !RUSTLEAKS_PERF_PACKAGE) {
    throw new Error("run this script with bazelisk run //bindings/node:perf");
  }
  const packageDir = path.dirname(path.join(root, ...RUSTLEAKS_PERF_PACKAGE.split("/")));
  const addonPath = path.join(root, ...RUSTLEAKS_PERF_ADDON.split("/"));
  console.log(`Node ${process.versions.node}, ${os.availableParallelism()} CPUs, ${os.cpus()[0]?.model ?? "unknown CPU"}, ${os.platform()} ${os.arch()}`);
  console.log(`${WARMUP} warmup and ${RUNS} runs per case, each case in its own process.\n`);
  console.log("| Case | Median | Runs (ms) | Max event-loop delay | Peak RSS |");
  console.log("| --- | --- | --- | --- | --- |");
  for (const name of Object.keys(CASES)) {
    const result = child(["--case", name, packageDir, addonPath]);
    console.log(
      `| ${name} | ${fixed(median(result.times))} ms | ${result.times.map(fixed).join(", ")} | ${fixed(result.maxDelayMs)} ms | ${Math.round(result.peakRssMiB)} MiB |`,
    );
  }
  const reads = child(["--reads", packageDir, addonPath]);
  console.log(`\nReads of a 4 KiB file, ${reads.workers} workers each scanning 10 MB on a pool of ${process.env.UV_THREADPOOL_SIZE ?? 4} threads:\n`);
  console.log("| Pool | Reads | Median | Max |");
  console.log("| --- | --- | --- | --- |");
  for (const [label, values] of [
    ["idle", reads.idle],
    ["every worker scanning", reads.busy],
  ]) {
    console.log(`| ${label} | ${values.length} | ${fixed(median(values))} ms | ${fixed(Math.max(...values))} ms |`);
  }
}

if (process.argv[2] === "--case") {
  runCase(process.argv[3], process.argv[4], process.argv[5]).then((result) => process.stdout.write(JSON.stringify(result)));
} else if (process.argv[2] === "--reads") {
  readLatency(process.argv[3], process.argv[4]).then((result) => process.stdout.write(JSON.stringify(result)));
} else {
  main();
}
