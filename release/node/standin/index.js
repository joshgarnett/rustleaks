"use strict";

// Stand-in for the rustleaks package, so that the npm packaging and the
// consumer tests in release/node run before //bindings/node:package exists.
// It has the shape of the real package: CommonJS, a loader that picks the
// platform package with literal require calls, and createEngine. It is not
// published. Replace it by pointing //release/node:root_package at
// //bindings/node:package.

const PACKAGES = {
  "darwin-arm64": () => require("@rustleaks/binding-darwin-arm64"),
  "darwin-x64": () => require("@rustleaks/binding-darwin-x64"),
  "linux-arm64-gnu": () => require("@rustleaks/binding-linux-arm64-gnu"),
  "linux-arm64-musl": () => require("@rustleaks/binding-linux-arm64-musl"),
  "linux-x64-gnu": () => require("@rustleaks/binding-linux-x64-gnu"),
  "linux-x64-musl": () => require("@rustleaks/binding-linux-x64-musl"),
  "win32-arm64-msvc": () => require("@rustleaks/binding-win32-arm64-msvc"),
  "win32-x64-msvc": () => require("@rustleaks/binding-win32-x64-msvc"),
};

const VERSION = require("./package.json").version;

class RustleaksError extends Error {
  constructor(message, code) {
    super(message);
    this.name = new.target.name;
    this.code = code;
  }
}

class LibraryError extends RustleaksError {
  constructor(message, kind, options) {
    super(message, "ERR_RUSTLEAKS_LIBRARY");
    this.kind = kind;
    if (options && "cause" in options) {
      this.cause = options.cause;
    }
  }
}

function isRustleaksError(value) {
  return value instanceof Error && typeof value.code === "string" && value.code.startsWith("ERR_RUSTLEAKS_");
}

function platformSuffix() {
  const { platform, arch } = process;
  if (platform === "linux") {
    const glibc = process.report.getReport().header.glibcVersionRuntime;
    return `linux-${arch}-${glibc ? "gnu" : "musl"}`;
  }
  if (platform === "win32") {
    return `win32-${arch}-msvc`;
  }
  return `${platform}-${arch}`;
}

function installed(suffix) {
  try {
    require.resolve(`@rustleaks/binding-${suffix}/package.json`);
    return true;
  } catch {
    return false;
  }
}

function loadAddon() {
  const suffix = platformSuffix();
  const load = PACKAGES[suffix];
  if (!load) {
    throw new LibraryError(`rustleaks has no native package for ${suffix}`, "unsupportedPlatform");
  }
  const expected = `@rustleaks/binding-${suffix}`;
  if (!installed(suffix)) {
    const found = Object.keys(PACKAGES)
      .filter((other) => other !== suffix && installed(other))
      .map((other) => `@rustleaks/binding-${other}`);
    const seen = found.length > 0 ? ` Found ${found.join(", ")}, which is for another system.` : "";
    throw new LibraryError(
      `rustleaks needs ${expected} on this system, and it is not installed.${seen} ` +
        "Run npm install on this system, and do not omit optional dependencies.",
      "packageMissing",
    );
  }
  let addon;
  try {
    addon = load();
  } catch (cause) {
    throw new LibraryError(`rustleaks cannot load ${expected}: ${cause.message}`, "loadFailed", { cause });
  }
  if (addon.version !== VERSION) {
    throw new LibraryError(`${expected} is version ${addon.version}, not ${VERSION}`, "versionMismatch");
  }
  return addon;
}

// Reads the finding records of a result buffer: rule IDs and lines only.
function findings(buffer) {
  const header = new Float64Array(buffer, 0, 20);
  if (header[1] !== 0) {
    throw new RustleaksError(`the scan ended with termination ${header[1]}`, "ERR_RUSTLEAKS_INCOMPLETE");
  }
  const count = header[12];
  const strings = header[13];
  const slots = new Float64Array(buffer, 0, header[15] / 8);
  const bytes = new Uint8Array(buffer, header[15]);
  const decoder = new TextDecoder();
  const text = (index) => {
    const offset = slots[20 + 2 * index];
    return decoder.decode(bytes.subarray(offset, offset + slots[21 + 2 * index]));
  };
  const list = [];
  for (let index = 0; index < count; index += 1) {
    const at = 20 + 2 * strings + 20 * index;
    list.push({ ruleId: text(slots[at]), startLine: slots[at + 10] });
  }
  return list;
}

async function createEngine() {
  const addon = loadAddon();
  const options = new Float64Array(13).fill(Number.NaN);
  const handle = await addon.engineNew(undefined, undefined, options);
  const info = addon.engineInfo(handle);
  let closed = false;
  return {
    get closed() {
      return closed;
    },
    rules: info.rules.map(({ id }) => ({ id })),
    async scanText(input) {
      const buffer = await addon.scan(handle, input, undefined, undefined, undefined, undefined);
      return { findings: findings(buffer) };
    },
    async close() {
      closed = true;
      await addon.engineClose(handle);
    },
  };
}

module.exports = { LibraryError, RustleaksError, createEngine, isRustleaksError };
