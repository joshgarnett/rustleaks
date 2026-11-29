"use strict";

// The loader: the ELF interpreter check against synthetic headers, the
// platform package for each system, each failure kind with a message that
// names its fix, and two copies of the package over one addon.

const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");

const { addonPath, installedPackage, load, markerConfig, packageDir, packageVersion, rejection, runNode } = require("./support.cjs");

const rustleaks = load();
const loader = require(path.join(packageDir, "loader.js"));
const addon = require(addonPath);

const PT_LOAD = 1;
const PT_INTERP = 3;

/** A synthetic ELF file with the given program headers and data after them. */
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

const reader = (bytes) => (offset, length) => bytes.subarray(offset, offset + length);
const interp = (name) => ({ type: PT_INTERP, content: Buffer.from(`${name}\0`) });

const MUSL_X64 = "/lib/ld-musl-x86_64.so.1";
const MUSL_ARM64 = "/lib/ld-musl-aarch64.so.1";
const GLIBC_X64 = "/lib64/ld-linux-x86-64.so.2";
const GLIBC_ARM64 = "/lib/ld-linux-aarch64.so.1";

test("the ELF interpreter is read from 32 and 64-bit, little and big-endian headers", () => {
  for (const wide of [true, false]) {
    for (const little of [true, false]) {
      const bytes = elf({ wide, little, headers: [{ type: PT_LOAD }, interp(MUSL_X64), { type: PT_LOAD }] });
      assert.equal(loader.elfInterpreter(reader(bytes)), MUSL_X64, `wide ${wide} little ${little}`);
    }
  }
  assert.equal(loader.elfInterpreter(reader(elf({ headers: [interp("/nix/store/x-glibc/lib/ld-linux-x86-64.so.2")] }))), "/nix/store/x-glibc/lib/ld-linux-x86-64.so.2");
  // A static executable has no interpreter.
  assert.equal(loader.elfInterpreter(reader(elf({ headers: [{ type: PT_LOAD }] }))), undefined);
  assert.equal(loader.elfInterpreter(reader(elf())), undefined);
});

test("bytes that are not a whole ELF file are an error", () => {
  const good = elf({ headers: [interp(MUSL_X64)] });
  const cases = [
    [Buffer.from("#!/bin/sh\n".padEnd(64)), /not an ELF file/],
    [elf({ magic: [0x7f, 0x45, 0x4c, 0x00] }), /not an ELF file/],
    [good.subarray(0, 40), /not an ELF file/],
    [good.subarray(0, 80), /program header table is cut short/],
    [good.subarray(0, good.length - 4), /interpreter name is cut short/],
  ];
  const wrongClass = Buffer.from(good);
  wrongClass[4] = 3;
  cases.push([wrongClass, /unknown ELF class 3/]);
  const wrongOrder = Buffer.from(good);
  wrongOrder[5] = 0;
  cases.push([wrongOrder, /unknown ELF byte order 0/]);
  for (const [bytes, message] of cases) {
    assert.throws(() => loader.elfInterpreter(reader(bytes)), message);
  }
  // A table of 65,535 entries of 65,535 bytes is refused before it is read.
  const huge = Buffer.from(good);
  huge.writeUInt16LE(0xffff, 54);
  huge.writeUInt16LE(0xffff, 56);
  const lengths = [];
  const read = (offset, length) => {
    lengths.push(length);
    return reader(huge)(offset, length);
  };
  assert.throws(() => loader.elfInterpreter(read), /program header table is 4294836225 bytes, more than 1048576/);
  assert.deepEqual(lengths, [64]);
});

test("the Node executable of this test is read as the system says", (t) => {
  const read = (offset, length) => {
    const fs = require("node:fs");
    const descriptor = fs.openSync(process.execPath, "r");
    try {
      const bytes = Buffer.alloc(length);
      return bytes.subarray(0, fs.readSync(descriptor, bytes, 0, length, offset));
    } finally {
      fs.closeSync(descriptor);
    }
  };
  if (process.platform !== "linux") {
    assert.throws(() => loader.elfInterpreter(read), /not an ELF file/);
    t.diagnostic(`${process.platform} executables are not ELF files`);
    return;
  }
  assert.match(loader.elfInterpreter(read), /\/ld-(musl-|linux)/);
});

/** A loader host with the given system, packages and executable. */
function host({ platform = "linux", arch = "x64", interpreter = GLIBC_X64, installed = [], loads = {}, version = packageVersion } = {}) {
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
      const error = new Error(`Cannot find module '@rustleaks/binding-${suffix}'`);
      error.code = "MODULE_NOT_FOUND";
      throw error;
    },
    packageInstalled: (suffix) => installed.includes(suffix),
    version,
  };
}

test("each supported system has its platform package", () => {
  const cases = [
    [{ platform: "darwin", arch: "arm64" }, "darwin-arm64"],
    [{ platform: "darwin", arch: "x64" }, "darwin-x64"],
    [{ platform: "win32", arch: "x64" }, "win32-x64-msvc"],
    [{ platform: "win32", arch: "arm64" }, "win32-arm64-msvc"],
    [{ arch: "x64", interpreter: GLIBC_X64 }, "linux-x64-gnu"],
    [{ arch: "arm64", interpreter: GLIBC_ARM64 }, "linux-arm64-gnu"],
    [{ arch: "x64", interpreter: MUSL_X64 }, "linux-x64-musl"],
    [{ arch: "arm64", interpreter: MUSL_ARM64 }, "linux-arm64-musl"],
  ];
  assert.deepEqual(cases.map(([, suffix]) => suffix).sort(), [...loader.SUFFIXES].sort());
  for (const [system, suffix] of cases) {
    assert.equal(loader.platformSuffix(host(system)), suffix);
  }
});

test("an unsupported system is a LibraryError of kind unsupportedPlatform", () => {
  const cases = [
    [{ platform: "freebsd" }, /no native addon for freebsd x64\. It supports Linux \(glibc or musl\), macOS and Windows on x64 and arm64; use the rustleaks command/],
    [{ platform: "linux", arch: "ia32" }, /no native addon for linux ia32/],
    [{ platform: "darwin", arch: "ppc64" }, /no native addon for darwin ppc64/],
    [{ interpreter: null }, /no ELF interpreter \(a static build\) on linux x64/],
    [{ interpreter: "/lib/ld-other.so.1" }, /ELF interpreter "\/lib\/ld-other\.so\.1" is neither glibc nor musl/],
  ];
  for (const [system, message] of cases) {
    const error = loader.loadFrom(host(system));
    assert.ok(error instanceof rustleaks.LibraryError);
    assert.equal(error.kind, "unsupportedPlatform");
    assert.match(error.message, message);
  }
  const unreadable = loader.loadFrom({
    ...host(),
    readExecutable() {
      throw new Error("EACCES: permission denied");
    },
  });
  assert.equal(unreadable.kind, "unsupportedPlatform");
  assert.match(unreadable.message, /cannot tell whether this Node uses glibc or musl: reading process.execPath failed: EACCES/);
  assert.match(unreadable.cause.message, /EACCES/);
});

test("a missing platform package names --omit=optional and bundlers", () => {
  const error = loader.loadFrom(host({ platform: "darwin", arch: "arm64" }));
  assert.ok(error instanceof rustleaks.LibraryError);
  assert.equal(error.kind, "packageMissing");
  assert.equal(error.code, "ERR_RUSTLEAKS_LIBRARY");
  assert.match(error.message, /^rustleaks needs @rustleaks\/binding-darwin-arm64, which is not installed\./);
  assert.match(error.message, /--omit=optional, --no-optional or --ignore-optional leaves it out/);
  assert.match(error.message, /mark rustleaks as external/);
  assert.equal(error.cause.code, "MODULE_NOT_FOUND");
});

test("node_modules from another system names the package expected and the one found", () => {
  const copied = loader.loadFrom(host({ arch: "x64", interpreter: GLIBC_X64, installed: ["darwin-arm64"] }));
  assert.equal(copied.kind, "packageMissing");
  assert.match(
    copied.message,
    /^rustleaks needs @rustleaks\/binding-linux-x64-gnu on this system, but found only @rustleaks\/binding-darwin-arm64: node_modules was installed on another system and copied here\. Run npm install/,
  );
  assert.match(copied.message, /npm install --os=linux --cpu=x64 --libc=glibc/);
  assert.doesNotMatch(copied.message, /This Node uses/);
  // Installed on glibc, run on musl: the message says which C library.
  const libc = loader.loadFrom(host({ arch: "arm64", interpreter: MUSL_ARM64, installed: ["linux-arm64-gnu"] }));
  assert.equal(libc.kind, "packageMissing");
  assert.match(libc.message, /found only @rustleaks\/binding-linux-arm64-gnu/);
  assert.match(libc.message, /This Node uses musl, and the package found is for glibc\./);
  assert.match(libc.message, /--libc=musl/);
});

test("an addon that cannot load, or is not an addon, is kind load", () => {
  const dlopen = Object.assign(new Error("dlopen failed: symbol not found"), { code: "ERR_DLOPEN_FAILED" });
  const failed = loader.loadFrom(host({ platform: "darwin", arch: "x64", loads: { "darwin-x64": dlopen } }));
  assert.equal(failed.kind, "load");
  assert.match(failed.message, /^@rustleaks\/binding-darwin-x64 is installed but its addon cannot load: dlopen failed/);
  assert.equal(failed.cause, dlopen);
  // A bundler's file loader gives a path, and a stub gives an empty object.
  for (const value of ["./rustleaks-1234.node", {}, null]) {
    const error = loader.loadFrom(host({ platform: "darwin", arch: "x64", loads: { "darwin-x64": value } }));
    assert.equal(error.kind, "load");
    assert.match(error.message, /did not load as a Node-API addon: it has no version constants\. If a bundler built this program, it replaced the addon; mark rustleaks as external, for example serverExternalPackages in Next\.js/);
  }
});

test("a Node without a Node-API function that the addon needs is kind load, before the version checks", () => {
  // On Windows the addon registers only missingNodeApi when this Node lacks
  // a function, or nothing when it cannot even set that.
  for (const platform of ["win32", "linux"]) {
    const suffix = platform === "win32" ? "win32-x64-msvc" : "linux-x64-gnu";
    const error = loader.loadFrom(host({ platform, loads: { [suffix]: { missingNodeApi: "napi_create_external" } } }));
    assert.ok(error instanceof rustleaks.LibraryError);
    assert.equal(error.kind, "load");
    assert.equal(
      error.message,
      `@rustleaks/binding-${suffix} cannot run on this Node, which does not export the Node-API function napi_create_external that the addon needs. ` +
        "rustleaks supports the official Node.js builds",
    );
    assert.equal(error.cause, undefined);
  }
  // The name wins over version constants of another version.
  const mixed = loader.loadFrom(host({ platform: "win32", loads: { "win32-x64-msvc": { ...addon, version: "9.9.9", missingNodeApi: "napi_get_cb_info" } } }));
  assert.equal(mixed.kind, "load");
  assert.match(mixed.message, /the Node-API function napi_get_cb_info that the addon needs/);
  const empty = loader.loadFrom(host({ platform: "win32", arch: "arm64", loads: { "win32-arm64-msvc": {} } }));
  assert.equal(empty.kind, "load");
  assert.equal(
    empty.message,
    "@rustleaks/binding-win32-arm64-msvc has no exports: this Node does not export a Node-API function that the addon needs, or a bundler replaced the addon with a stub. " +
      "rustleaks supports the official Node.js builds. If a bundler built this program, mark rustleaks as external, for example serverExternalPackages in Next.js",
  );
  // A file path from a bundler on Windows, and an empty object elsewhere, are the bundler case.
  for (const [platform, value] of [["win32", "./rustleaks-1234.node"], ["linux", {}]]) {
    const suffix = platform === "win32" ? "win32-x64-msvc" : "linux-x64-gnu";
    const error = loader.loadFrom(host({ platform, loads: { [suffix]: value } }));
    assert.equal(error.kind, "load");
    assert.match(error.message, /did not load as a Node-API addon: it has no version constants/);
    assert.doesNotMatch(error.message, /Node-API function/);
  }
});

test("an addon of another version is kind version, with both versions", () => {
  const other = { version: "9.9.9", nativeAbi: addon.nativeAbi, resultFormat: addon.resultFormat };
  const error = loader.loadFrom(host({ platform: "win32", loads: { "win32-x64-msvc": other } }));
  assert.equal(error.kind, "version");
  assert.match(
    error.message,
    new RegExp(`^@rustleaks/binding-win32-x64-msvc is version 9\\.9\\.9 \\(native ABI 1, result format 1\\), but the rustleaks package is version ${packageVersion.replaceAll(".", "\\.")}`),
  );
  assert.ok(error.message.endsWith(`Install the same version of both: npm install rustleaks@${packageVersion}`));
  for (const changed of [{ nativeAbi: 2 }, { resultFormat: 2 }]) {
    const mismatch = loader.loadFrom(host({ platform: "win32", loads: { "win32-x64-msvc": { ...addon, ...changed } } }));
    assert.equal(mismatch.kind, "version");
  }
  assert.equal(loader.loadFrom(host({ platform: "win32", loads: { "win32-x64-msvc": addon } })), addon);
});

test("without its platform package, importing works and createEngine rejects with the fix", async () => {
  // A fresh copy of the package, with no test hook: it looks for the real
  // platform package, which no Bazel test installs.
  const { directory } = installedPackage();
  const script = `
const rustleaks = require("rustleaks");
rustleaks.createEngine().then(
  () => console.log("loaded"),
  (error) => console.log(JSON.stringify({ name: error.name, kind: error.kind, message: error.message, library: rustleaks.isRustleaksError(error) })),
);
`;
  const child = await runNode(["-e", script], { cwd: directory, packagePath: "", addon: "" });
  assert.equal(child.stderr, "");
  assert.equal(child.code, 0);
  const error = JSON.parse(child.stdout);
  assert.equal(error.name, "LibraryError");
  assert.equal(error.library, true);
  if (["darwin", "linux", "win32"].includes(process.platform) && ["x64", "arm64"].includes(process.arch)) {
    assert.equal(error.kind, "packageMissing");
    assert.match(error.message, /^rustleaks needs @rustleaks\/binding-/);
  } else {
    assert.equal(error.kind, "unsupportedPlatform");
  }
});

test("a failed load is tried again on the next createEngine", { skip: !["darwin", "linux", "win32"].includes(process.platform) || !["x64", "arm64"].includes(process.arch) }, async () => {
  // The first createEngine finds no platform package. The program then
  // adds one that holds the Bazel addon to a folder on NODE_PATH, which
  // require searches after the node_modules folders above the package, and
  // the next call loads it.
  const { directory } = installedPackage();
  const script = `
const fs = require("node:fs");
const path = require("node:path");
const rustleaks = require("rustleaks");
(async () => {
  const first = await rustleaks.createEngine().then(() => undefined, (error) => error);
  const name = /^rustleaks needs (@rustleaks\\/binding-[a-z0-9-]+), which is not installed/.exec(first.message)[1];
  const folder = path.join(process.env.NODE_PATH, ...name.split("/"));
  fs.mkdirSync(folder, { recursive: true });
  fs.writeFileSync(path.join(folder, "package.json"), JSON.stringify({ name, version: "0.0.0", main: "index.js" }));
  fs.writeFileSync(path.join(folder, "index.js"), "module.exports = require(" + JSON.stringify(process.argv[1]) + ");");
  const engine = await rustleaks.createEngine({ config: process.argv[2] });
  console.log(JSON.stringify({ first: first.kind, rules: engine.rules.map((rule) => rule.id) }));
  await engine.close();
})();
`;
  const env = { NODE_PATH: path.join(directory, "later") };
  const child = await runNode(["-e", script, addonPath, markerConfig], { cwd: directory, env, packagePath: "", addon: "" });
  assert.deepEqual([child.code, child.stderr], [0, ""]);
  assert.deepEqual(JSON.parse(child.stdout), { first: "packageMissing", rules: ["example-marker"] });
});

test("a Node older than 24 is kind unsupportedPlatform, and 24 and later are not", () => {
  for (const version of ["24.0.0", "24.22.3", "26.13.1", "30.0.0-pre"]) {
    assert.equal(loader.unsupportedNode(version), undefined, version);
  }
  for (const version of ["22.12.0", "23.11.1", "18.20.8", ""]) {
    const error = loader.unsupportedNode(version);
    assert.ok(error instanceof rustleaks.LibraryError, version);
    assert.equal(error.kind, "unsupportedPlatform");
    assert.equal(error.message, `rustleaks needs Node.js 24 or later, and this is Node.js ${version}`);
  }
});

test("on a Node older than 24, importing works and createEngine rejects with the version", async () => {
  // The child poses as Node 22 and lacks the ArrayBuffer detached getter,
  // which older Node lines do not have.
  const { directory } = installedPackage();
  const script = `
Object.defineProperty(process.versions, "node", { value: "22.12.0" });
delete ArrayBuffer.prototype.detached;
const rustleaks = require("rustleaks");
rustleaks.createEngine({ config: new Uint8Array(1) }).then(
  () => console.log("built"),
  (error) => console.log(JSON.stringify({ name: error.name, kind: error.kind, message: error.message })),
);
`;
  const child = await runNode(["-e", script], { cwd: directory, packagePath: "", addon: "" });
  assert.deepEqual([child.code, child.stderr], [0, ""]);
  assert.deepEqual(JSON.parse(child.stdout), {
    name: "LibraryError",
    kind: "unsupportedPlatform",
    message: "rustleaks needs Node.js 24 or later, and this is Node.js 22.12.0",
  });
});

test("the test hook checks the addon's versions too", () => {
  const copy = installedPackage();
  const hook = require(path.join(copy.packageDir, "loader.js"));
  assert.throws(() => hook._useAddonForTests({ ...addon, version: "0.0.0" }), (error) => error.kind === "version");
});

test("two copies of the package over one addon keep their own classes", async () => {
  const copies = [installedPackage(), installedPackage()].map(({ packageDir: directory }) => load(directory));
  const [first, second] = copies;
  assert.notEqual(first.ConfigError, second.ConfigError);
  const engines = await Promise.all(copies.map((copy) => copy.createEngine({ config: markerConfig })));
  for (const [index, copy] of copies.entries()) {
    const other = copies[1 - index];
    const error = await rejection(copy.createEngine({ config: "[" }));
    assert.ok(error instanceof copy.ConfigError && error instanceof copy.RustleaksError);
    assert.ok(!(error instanceof other.ConfigError));
    assert.ok(other.isRustleaksError(error) && copy.isRustleaksError(error));
    const closed = await rejection(engines[index].close().then(() => engines[index].scanText("x")));
    assert.ok(closed instanceof copy.ClosedError && !(closed instanceof other.ClosedError));
  }
  // Both copies scan through the one addon.
  const fresh = await Promise.all(copies.map((copy) => copy.createEngine({ config: markerConfig })));
  const results = await Promise.all(fresh.map((engine) => engine.scanText("MARK-ABCD")));
  assert.deepEqual(
    results.map((result) => result.findings[0].secret),
    ["ABCD", "ABCD"],
  );
  await Promise.all(fresh.map((engine) => engine.close()));
});
