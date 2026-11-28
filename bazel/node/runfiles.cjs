"use strict";

// Runfiles paths for the node_test and ts_typecheck_test launchers. Bazel
// starts tests in the main repository directory of the runfiles tree.

const path = require("node:path");

function root() {
  const directory = process.env.RUNFILES_DIR || process.env.TEST_SRCDIR;
  if (!directory) {
    process.stderr.write("node_test: neither RUNFILES_DIR nor TEST_SRCDIR is set\n");
    process.exit(1);
  }
  return path.resolve(directory);
}

// Returns the absolute path of a runfiles path such as "_main/a/b.js".
function resolve(runfilesPath) {
  return path.join(root(), ...runfilesPath.split("/"));
}

// Returns a copy of the environment for child processes, with relative
// LD_LIBRARY_PATH entries made absolute. Bazel sets them relative to the
// working directory, which a child may change.
function childEnvironment() {
  const env = { ...process.env };
  if (env.LD_LIBRARY_PATH) {
    env.LD_LIBRARY_PATH = env.LD_LIBRARY_PATH.split(":")
      .filter((entry) => entry !== "")
      .map((entry) => path.resolve(entry))
      .join(":");
  }
  return env;
}

module.exports = { childEnvironment, resolve };
