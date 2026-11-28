// Scans every file below a folder, as many at once as the engine has
// workers, with a timeout for each file.
//
// Usage: node scan_tree.mjs FOLDER
//
// It skips .git folders and files over the engine's input limit, reports
// each file it cannot scan, and exits with 1 when it finds a secret, 0 when
// it finds none and 2 when it could not scan every file.

import { open, readdir } from "node:fs/promises";
import { join } from "node:path";

import { createEngine, IncompleteScanError } from "rustleaks";

async function* files(folder) {
  for (const entry of await readdir(folder, { withFileTypes: true })) {
    const path = join(folder, entry.name);
    if (entry.isDirectory() && entry.name !== ".git") {
      yield* files(path);
    } else if (entry.isFile()) {
      yield path;
    }
  }
}

async function scanFile(engine, path) {
  const file = await open(path, "r");
  try {
    const { size } = await file.stat();
    if (size > engine.maxInputBytes) {
      return { path, problem: `${size} bytes, more than the input limit` };
    }
    const data = await file.readFile();
    const { findings } = await engine.scanBytes(data, { path, timeoutMs: 30_000 });
    return { path, findings };
  } finally {
    await file.close();
  }
}

async function main(args) {
  if (args.length !== 1) {
    console.error("usage: node scan_tree.mjs FOLDER");
    return 2;
  }
  await using engine = await createEngine();
  const paths = [];
  for await (const path of files(args[0])) {
    paths.push(path);
  }
  paths.sort();
  // Scans beyond the worker count would wait in the engine; reading only as
  // many files as can be scanned keeps memory bounded.
  const results = [];
  let next = 0;
  const worker = async () => {
    while (next < paths.length) {
      const path = paths[next++];
      try {
        results.push(await scanFile(engine, path));
      } catch (error) {
        // An unreadable file, or a scan that stopped, does not stop the others.
        const problem = error instanceof IncompleteScanError ? `scan stopped: ${error.termination}` : error.message;
        results.push({ path, problem });
      }
    }
  };
  await Promise.all(Array.from({ length: engine.workers }, worker));
  let found = false;
  let failed = false;
  for (const result of results.sort((a, b) => (a.path < b.path ? -1 : 1))) {
    if (result.problem !== undefined) {
      failed = true;
      console.error(`${result.path}: cannot scan: ${result.problem}`);
      continue;
    }
    for (const finding of result.findings) {
      found = true;
      console.log(`${result.path}:${finding.startLine}: ${finding.ruleId}`);
    }
  }
  return failed ? 2 : found ? 1 : 0;
}

process.exitCode = await main(process.argv.slice(2));
