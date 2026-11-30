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

const { resolve: runfile } = require("../../../bazel/node/runfiles.cjs");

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

const PT_LOAD = 1;
const PT_INTERP = 3;

/** The ELF interpreter of glibc on x86_64, the default of loaderHost. */
const GLIBC_X64 = "/lib64/ld-linux-x86-64.so.2";

/**
 * A synthetic ELF file with the given program headers and data after them.
 *
 * @param {{ wide?: boolean, little?: boolean, headers?: { type: number, content?: Buffer }[], magic?: number[] }} [options]
 */
function elf({ wide = true, little = true, headers = [], magic = [0x7f, 0x45, 0x4c, 0x46] } = {}) {
  const ehsize = wide ? 64 : 52;
  const entrySize = wide ? 56 : 32;
  const tableOffset = ehsize;
  let dataOffset = tableOffset + entrySize * headers.length;
  const data = [];
  const table = Buffer.alloc(entrySize * headers.length);
  headers.forEach(({ type, content = Buffer.alloc(0) }, index) => {
    const at = index * entrySize;
    const write32 = (offset, value) => (little ? table.writeUInt32LE(value, at + offset) : table.writeUInt32BE(value, at + offset));
    const writeWord = (offset, value) =>
      wide
        ? little
          ? table.writeBigUInt64LE(BigInt(value), at + offset)
          : table.writeBigUInt64BE(BigInt(value), at + offset)
        : write32(offset, value);
    write32(0, type);
    writeWord(wide ? 8 : 4, dataOffset);
    writeWord(wide ? 32 : 16, content.length);
    data.push(content);
    dataOffset += content.length;
  });
  const header = Buffer.alloc(ehsize);
  Buffer.from(magic).copy(header);
  header[4] = wide ? 2 : 1;
  header[5] = little ? 1 : 2;
  header[6] = 1;
  const write16 = (offset, value) => (little ? header.writeUInt16LE(value, offset) : header.writeUInt16BE(value, offset));
  if (wide) {
    little ? header.writeBigUInt64LE(BigInt(tableOffset), 32) : header.writeBigUInt64BE(BigInt(tableOffset), 32);
    write16(54, entrySize);
    write16(56, headers.length);
  } else {
    little ? header.writeUInt32LE(tableOffset, 28) : header.writeUInt32BE(tableOffset, 28);
    write16(42, entrySize);
    write16(44, headers.length);
  }
  return Buffer.concat([header, table, ...data]);
}

/** The read function of the loader over bytes. */
const reader = (bytes) => (offset, length) => bytes.subarray(offset, offset + length);

/** A PT_INTERP program header that names an interpreter. */
const interp = (name) => ({ type: PT_INTERP, content: Buffer.from(`${name}\0`) });

/**
 * A host for the loader's loadFrom: the system, the ELF interpreter of the
 * Node executable (null for none), the platform packages that are
 * installed, and what requiring each one returns or throws. A package that
 * is not in `loads` is not found.
 *
 * @param {{ platform?: string, arch?: string, interpreter?: string | null, installed?: string[], loads?: Record<string, unknown>, version?: string }} [options]
 */
function loaderHost({ platform = "linux", arch = "x64", interpreter = GLIBC_X64, installed = [], loads = {}, version = packageVersion } = {}) {
  const bytes = interpreter === null ? elf() : elf({ headers: [interp(interpreter)] });
  return {
    platform,
    arch,
    readExecutable: reader(bytes),
    requirePackage(suffix) {
      if (suffix in loads) {
        const value = loads[suffix];
        if (value instanceof Error) {
          throw value;
        }
        return value;
      }
      /** @type {NodeJS.ErrnoException} */
      const error = new Error(`Cannot find module '@rustleaks/binding-${suffix}'`);
      error.code = "MODULE_NOT_FOUND";
      throw error;
    },
    packageInstalled: (suffix) => installed.includes(suffix),
    version,
  };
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
  copyContents(packageDir, target);
  return { directory, packageDir: target };
}

/**
 * Copies a folder with the contents of its files. The runfiles tree holds
 * links to Bazel's output, and on Node 24 fs.cpSync keeps the links inside
 * a folder even with `dereference`, so a copy made with it loads its modules
 * from Bazel's output and not from the copy.
 */
function copyContents(source, target) {
  fs.mkdirSync(target, { recursive: true });
  for (const name of fs.readdirSync(source)) {
    const from = path.join(source, name);
    const to = path.join(target, name);
    if (fs.statSync(from).isDirectory()) {
      copyContents(from, to);
    } else {
      fs.copyFileSync(from, to);
    }
  }
}

const preload = path.join(__dirname, "preload.cjs");

/**
 * Runs a Node program in a new process with the package of `packagePath`
 * set to use the Bazel addon. Resolves with the exit code, signal, stdout
 * and stderr.
 *
 * @param {string[]} args
 * @param {{ cwd?: string, env?: NodeJS.ProcessEnv, packagePath?: string, addon?: string, input?: string | Buffer, timeoutMs?: number }} [options]
 * @returns {Promise<{ code: number | null, signal: NodeJS.Signals | null, stdout: string, stderr: string }>}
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
  GLIBC_X64,
  PT_LOAD,
  addonPath,
  awsKey,
  elf,
  installedPackage,
  interp,
  load,
  loaderHost,
  markerConfig,
  packageDir,
  packageVersion,
  reader,
  rejection,
  repoFile,
  runNode,
  runfile,
  runfiles,
  temporaryDirectory,
  testAddonPath,
};
