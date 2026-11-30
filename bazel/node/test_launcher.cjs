"use strict";

// Starts `node --test` for a node_test target. Bazel runs the pinned Node
// executable with this file as its first argument. The target passes the
// test files, the expected Node line and the Node options in RUSTLEAKS_NODE_
// LAUNCHER_* variables, which the tests do not see.

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const runfiles = require("./runfiles.cjs");

/** @returns {never} */
function fail(message) {
  process.stderr.write(`node_test: ${message}\n`);
  process.exit(1);
}

const line = process.env.RUSTLEAKS_NODE_LAUNCHER_LINE;
if (process.versions.node.split(".")[0] !== line) {
  fail(`expected Node ${line}, got ${process.versions.node}`);
}

const files = JSON.parse(process.env.RUSTLEAKS_NODE_LAUNCHER_FILES || "[]");
const options = JSON.parse(process.env.RUSTLEAKS_NODE_LAUNCHER_OPTIONS || "[]");
if (files.length === 0) {
  fail("no test files");
}

const env = runfiles.childEnvironment();
for (const name of Object.keys(env)) {
  if (name.startsWith("RUSTLEAKS_NODE_LAUNCHER_")) {
    delete env[name];
  }
}

const args = [
  // Test files and the modules they load are links in the runfiles tree.
  // Keeping the link paths lets relative requires find built files there.
  "--preserve-symlinks",
  "--preserve-symlinks-main",
  ...options,
  "--test",
  ...files.map((file) => {
    const resolved = runfiles.resolve(file);
    if (!fs.existsSync(resolved)) {
      fail(`test file ${file} is not in the runfiles tree at ${resolved}`);
    }
    return resolved;
  }),
];

const result = spawnSync(process.execPath, args, { env, stdio: "inherit" });
if (result.error) {
  fail(`cannot start ${path.basename(process.execPath)}: ${result.error.message}`);
}
if (result.signal) {
  fail(`node --test ended by ${result.signal}`);
}
process.exit(result.status);
