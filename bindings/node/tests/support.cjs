"use strict";

// Shared helpers of the package tests. The tests load the package that
// Bazel compiled and the addon that Bazel built, through the loader's
// internal test hook: no environment variable changes where the package
// loads its addon from. Key-shaped values are built at run time.

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const root = path.resolve(process.env.RUNFILES_DIR || process.env.TEST_SRCDIR);

/** The absolute path of a runfiles path such as "_main/a/b". */
function runfile(runfilesPath) {
  return path.join(root, ...runfilesPath.split("/"));
}

/** The runfiles paths in an environment variable, split on spaces. */
function runfiles(variable) {
  const value = process.env[variable];
  if (!value) {
    throw new Error(`${variable} is not set`);
  }
  return value.split(" ").map(runfile);
}

/** A file of the main repository in the runfiles tree. */
function repoFile(relative) {
  return runfile(`_main/${relative}`);
}

const packageDir = path.dirname(runfiles("RUSTLEAKS_TEST_PACKAGE")[0]);
const addonPath = runfiles("RUSTLEAKS_TEST_ADDON")[0];
const testAddonPath = process.env.RUSTLEAKS_TEST_HOOK_ADDON ? runfiles("RUSTLEAKS_TEST_HOOK_ADDON")[0] : undefined;

/** The compiled package, set up to use the addon that Bazel built. */
function load(directory = packageDir, addon = addonPath) {
  require(path.join(directory, "loader.js"))._useAddonForTests(require(addon));
  return require(path.join(directory, "index.js"));
}

/** The version of the package. */
const packageVersion = JSON.parse(fs.readFileSync(path.join(packageDir, "package.json"), "utf8")).version;

/** A synthetic AWS access key ID, built so that this file holds none. */
function awsKey() {
  return ["AK", "IA", "LALEMEL3", "3243OLIB"].join("");
}

/** A configuration with one synthetic rule: MARK- and four capitals. */
const markerConfig = `
[[rules]]
id = "example-marker"
description = "A synthetic marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
tags = ["synthetic"]
`;

/** Resolves with the error that a Promise rejects with. */
async function rejection(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail("expected a rejection");
}

/** A new empty directory below TEST_TMPDIR. */
function temporaryDirectory(prefix = "node-test-") {
  return fs.mkdtempSync(path.join(process.env.TEST_TMPDIR || os.tmpdir(), prefix));
}

/**
 * A directory with a copy of the package as node_modules/rustleaks, so a
 * program there can require or import "rustleaks".
 */
function installedPackage() {
  const directory = temporaryDirectory("install-");
  const target = path.join(directory, "node_modules", "rustleaks");
  fs.cpSync(packageDir, target, { recursive: true, dereference: true });
  return { directory, packageDir: target };
}

const preload = path.join(__dirname, "preload.cjs");

/**
 * Runs a Node program in a new process with the package of `packagePath`
 * set to use the Bazel addon. Resolves with the exit code, signal, stdout
 * and stderr.
 */
function runNode(args, { cwd, env = {}, packagePath = packageDir, addon = addonPath, input, timeoutMs = 120_000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--require", preload, ...args], {
      cwd,
      env: {
        ...process.env,
        ...env,
        RUSTLEAKS_PRELOAD_PACKAGE: packagePath,
        RUSTLEAKS_PRELOAD_ADDON: addon,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.setEncoding("utf8").on("data", (chunk) => {
      stderr += chunk;
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
    }, timeoutMs);
    child.on("error", reject);
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });
    child.stdin.end(input);
  });
}

module.exports = {
  addonPath,
  awsKey,
  installedPackage,
  load,
  markerConfig,
  packageDir,
  packageVersion,
  rejection,
  repoFile,
  runNode,
  runfile,
  runfiles,
  temporaryDirectory,
  testAddonPath,
};
