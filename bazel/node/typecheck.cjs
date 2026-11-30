"use strict";

// Type checks consumer TypeScript for a ts_typecheck_test target. Bazel runs
// the pinned Node executable with this file as its first argument. The
// target passes the compiler, the files and the modules in RUSTLEAKS_
// TYPECHECK_* variables. This writes a tsconfig in the test's temporary
// directory with absolute paths and runs the compiler with noEmit.

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const runfiles = require("./runfiles.cjs");

/** @returns {never} */
function fail(message) {
  process.stderr.write(`ts_typecheck_test: ${message}\n`);
  process.exit(1);
}

/** @returns {string} the value of the environment variable `name`. */
function required(name) {
  const value = process.env[name];
  if (value === undefined) {
    fail(`${name} is not set`);
  }
  return value;
}

function slashes(file) {
  return file.split(path.sep).join("/");
}

function located(runfilesPath) {
  const resolved = runfiles.resolve(runfilesPath);
  if (!fs.existsSync(resolved)) {
    fail(`${runfilesPath} is not in the runfiles tree at ${resolved}`);
  }
  return slashes(resolved);
}

const line = process.env.RUSTLEAKS_NODE_LAUNCHER_LINE;
if (process.versions.node.split(".")[0] !== line) {
  fail(`expected Node ${line}, got ${process.versions.node}`);
}

const compiler = located(process.env.RUSTLEAKS_TYPECHECK_COMPILER);
const native = process.env.RUSTLEAKS_TYPECHECK_NATIVE === "1";
const files = JSON.parse(required("RUSTLEAKS_TYPECHECK_FILES")).map(located);
const modules = JSON.parse(required("RUSTLEAKS_TYPECHECK_MODULES"));
const tsconfig = process.env.RUSTLEAKS_TYPECHECK_TSCONFIG;

/** @type {Record<string, string[]>} */
const paths = { "undici-types": [located(process.env.RUSTLEAKS_TYPECHECK_UNDICI_TYPES)] };
for (const [name, declaration] of Object.entries(modules)) {
  paths[name] = [located(declaration)];
}

const compilerOptions = {
  noEmit: true,
  paths,
  preserveSymlinks: true,
  typeRoots: [located(process.env.RUSTLEAKS_TYPECHECK_TYPE_ROOT)],
  types: ["node"],
};
/** @type {{ compilerOptions: object, extends?: string, files: string[], include: string[] }} */
const config = { compilerOptions, files, include: [] };
if (tsconfig) {
  config.extends = located(tsconfig);
} else {
  Object.assign(compilerOptions, { module: "nodenext", strict: true, target: "es2022" });
}

const temporary = process.env.TEST_TMPDIR;
if (!temporary) {
  fail("TEST_TMPDIR is not set");
}
const configPath = path.join(temporary, "tsconfig.json");
fs.writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`);

const args = ["--project", configPath, "--pretty", "false"];
const command = native ? compiler : process.execPath;
const result = spawnSync(command, native ? args : [compiler, ...args], {
  env: runfiles.childEnvironment(),
  stdio: "inherit",
});
if (result.error) {
  fail(`cannot start ${command}: ${result.error.message}`);
}
if (result.signal) {
  fail(`the compiler ended by ${result.signal}`);
}
process.exit(result.status);
