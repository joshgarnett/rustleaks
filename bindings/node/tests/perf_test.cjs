"use strict";

// The performance script still runs: every case once on a small input, with
// RUSTLEAKS_PERF_SMOKE=1. It checks the script's own result checks and its
// tables, not any time.

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const { childEnvironment, resolve: runfile } = require("../../../bazel/node/runfiles.cjs");

test("the performance script runs every case on a small input", () => {
  const env = {
    ...childEnvironment(),
    RUSTLEAKS_PERF_SMOKE: "1",
    RUSTLEAKS_PERF_PACKAGE: process.env.RUSTLEAKS_TEST_PACKAGE,
    RUSTLEAKS_PERF_ADDON: process.env.RUSTLEAKS_TEST_ADDON,
  };
  const result = spawnSync(process.execPath, [runfile("_main/bindings/node/perf.cjs")], {
    encoding: "utf8",
    env,
    maxBuffer: 16 * 1024 * 1024,
  });
  assert.equal(result.status, 0, result.stderr);
  const headers = ["| Case ", "| Pool ", "| --- "];
  const rows = result.stdout
    .split("\n")
    .filter((line) => line.startsWith("| ") && !headers.some((header) => line.startsWith(header)));
  // Six scan cases, then the idle and busy read rows.
  assert.equal(rows.length, 8, result.stdout);
  assert.match(rows[6], /^\| idle \| 5 \|/);
  assert.match(rows[7], /^\| every worker scanning \| [1-9]/);
});
