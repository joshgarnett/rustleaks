"use strict";

// Installs the nine packed npm packages as a user would and runs them.
//
// RUSTLEAKS_NPM_PACKAGES names a folder with the tarballs that
// `cargo xtask bindings npm-packages` wrote. A registry on 127.0.0.1 serves
// them, and the npm that ships with this Node line installs rustleaks from
// it with scripts disabled and no other network access. Then the test runs
// a CommonJS program and an ES module that imports every export by name,
// type checks a TypeScript program against the installed package with each
// TypeScript compiler of RUSTLEAKS_CONSUMER_TOOLS, and checks the loader's
// errors from real installs without the platform package and with the
// package of another system.
//
// RUSTLEAKS_CONSUMER_TOOLS names a JSON file that maps tool names to their
// runfiles paths, or to absolute paths when the test runs outside Bazel.
// RUSTLEAKS_EXPORTS names the export list of the package tests, and
// RUSTLEAKS_TYPESCRIPT_VERSIONS lists the TypeScript versions to check.

const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, before, test } = require("node:test");

const runfiles = require("../../../bazel/node/runfiles.cjs");
const { readPackage } = require("./registry.cjs");

// The eight platform packages and the npm --os, --cpu and --libc values
// that select each one.
const PLATFORMS = {
  "darwin-arm64": { os: "darwin", cpu: "arm64" },
  "darwin-x64": { os: "darwin", cpu: "x64" },
  "linux-arm64-gnu": { os: "linux", cpu: "arm64", libc: "glibc" },
  "linux-arm64-musl": { os: "linux", cpu: "arm64", libc: "musl" },
  "linux-x64-gnu": { os: "linux", cpu: "x64", libc: "glibc" },
  "linux-x64-musl": { os: "linux", cpu: "x64", libc: "musl" },
  "win32-arm64-msvc": { os: "win32", cpu: "arm64" },
  "win32-x64-msvc": { os: "win32", cpu: "x64" },
};

const SOURCES = __dirname;

function locate(entry) {
  return path.isAbsolute(entry) ? entry : runfiles.resolve(entry);
}

function required(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is not set`);
  }
  return value;
}

// The exports of the package, the list that the package tests check. The
// ES module imports each by name.
const EXPORTS = JSON.parse(fs.readFileSync(locate(required("RUSTLEAKS_EXPORTS")), "utf8"));

// The platform package that npm should pick for this process.
function hostSuffix() {
  const { arch, platform } = process;
  if (platform === "linux") {
    const report = /** @type {{ header: { glibcVersionRuntime?: string } }} */ (process.report.getReport());
    const glibc = report.header.glibcVersionRuntime;
    return `linux-${arch}-${glibc ? "gnu" : "musl"}`;
  }
  return platform === "win32" ? `win32-${arch}-msvc` : `${platform}-${arch}`;
}

// The other systems whose node_modules a user might copy here: another
// operating system, and on Linux the other C library.
function otherSuffixes(host) {
  const others = host.startsWith("linux-") ? ["darwin-arm64"] : ["linux-x64-gnu"];
  if (host.endsWith("-gnu")) {
    others.push(host.replace(/-gnu$/, "-musl"));
  } else if (host.endsWith("-musl")) {
    others.push(host.replace(/-musl$/, "-gnu"));
  }
  return others;
}

const line = process.versions.node.split(".")[0];
const tools = JSON.parse(fs.readFileSync(locate(required("RUSTLEAKS_CONSUMER_TOOLS")), "utf8"));
const npm = locate(tools[`npm${line}`]);
const host = hostSuffix();
const work = fs.mkdtempSync(path.join(process.env.TEST_TMPDIR || os.tmpdir(), "npm-consumer-"));
const packagesDirectory = required("RUSTLEAKS_NPM_PACKAGES");
const packages = new Map(
  fs
    .readdirSync(packagesDirectory)
    .filter((name) => name.endsWith(".tgz"))
    .map((name) => readPackage(path.join(packagesDirectory, name)))
    .map((read) => [read.manifest.name, read]),
);
const version = packages.get("rustleaks")?.manifest.version;

// The registry runs in its own process, because npm runs synchronously
// here. It logs each request to a file.
const registryLog = path.join(work, "registry.log");
let registry;
let registryUrl;

function resetRequests() {
  fs.writeFileSync(registryLog, "");
}

// The names of the packages whose tarball npm downloaded since the reset.
function downloaded() {
  return fs
    .readFileSync(registryLog, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line))
    .filter((request) => request.tarball)
    .map((request) => request.name);
}

function run(command, args, cwd, env = {}) {
  const result = spawnSync(command, args, {
    cwd,
    encoding: "utf8",
    env: { ...runfiles.childEnvironment(), ...env },
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) {
    throw result.error;
  }
  return result;
}

function check(result, what) {
  assert.equal(result.status, 0, `${what} exited with ${result.status}\n${result.stdout}\n${result.stderr}`);
  return result.stdout;
}

// Makes an empty CommonJS project and runs npm install in it with extra
// arguments. Every install has its own npm cache, so the registry sees each
// download. A proxy on a closed port makes any request that does not go to
// the registry fail.
let projects = 0;
function install(args) {
  projects += 1;
  const project = path.join(work, `project-${projects}`);
  const home = path.join(work, `home-${projects}`);
  fs.mkdirSync(project);
  fs.mkdirSync(home);
  const userConfig = path.join(home, "user.npmrc");
  const globalConfig = path.join(home, "global.npmrc");
  fs.writeFileSync(userConfig, "");
  fs.writeFileSync(globalConfig, "");
  fs.writeFileSync(
    path.join(project, "package.json"),
    `${JSON.stringify({ name: "rustleaks-consumer", version: "1.0.0", private: true, type: "commonjs" }, null, 2)}\n`,
  );
  resetRequests();
  const result = run(
    process.execPath,
    [npm, "install", "--ignore-scripts", "--no-audit", "--no-fund", "--save-exact", ...args, `rustleaks@${version}`],
    project,
    {
      HOME: home,
      USERPROFILE: home,
      npm_config_cache: path.join(home, "cache"),
      npm_config_globalconfig: globalConfig,
      npm_config_https_proxy: "http://127.0.0.1:9",
      npm_config_noproxy: "127.0.0.1",
      npm_config_proxy: "http://127.0.0.1:9",
      npm_config_registry: registryUrl,
      npm_config_update_notifier: "false",
      npm_config_userconfig: userConfig,
    },
  );
  check(result, `npm install ${args.join(" ")}`);
  return project;
}

// The platform packages installed in a project.
function bindings(project) {
  const scope = path.join(project, "node_modules", "@rustleaks");
  return fs.existsSync(scope) ? fs.readdirSync(scope).sort() : [];
}

// Copies a folder with the files that its links point to, as an npm
// install would leave them. Bazel gives a test its runfiles as links, and
// TypeScript would follow them out of the project.
function copyTree(source, destination) {
  fs.mkdirSync(destination, { recursive: true });
  for (const entry of fs.readdirSync(source)) {
    const from = path.join(source, entry);
    const to = path.join(destination, entry);
    if (fs.statSync(from).isDirectory()) {
      copyTree(from, to);
    } else {
      fs.copyFileSync(from, to);
    }
  }
}

function copy(file, project, name = path.basename(file)) {
  fs.copyFileSync(path.join(SOURCES, file), path.join(project, name));
}

before(async () => {
  assert.ok(version, "the packages folder has no rustleaks tarball");
  assert.deepEqual(
    [...packages.keys()].sort(),
    ["rustleaks", ...Object.keys(PLATFORMS).map((suffix) => `@rustleaks/binding-${suffix}`)].sort(),
  );
  resetRequests();
  registry = spawn(process.execPath, [path.join(SOURCES, "registry.cjs"), packagesDirectory, registryLog], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  registryUrl = await new Promise((resolve, reject) => {
    let output = "";
    registry.stdout.on("data", (chunk) => {
      output += chunk;
      const end = output.indexOf("\n");
      if (end !== -1) {
        resolve(output.slice(0, end));
      }
    });
    registry.once("exit", (code) => reject(new Error(`the registry exited with ${code}`)));
  });
});

after(() => {
  registry.kill();
});

test("the packages name one version and the platform packages", () => {
  const root = packages.get("rustleaks")?.manifest;
  assert.ok(root);
  assert.deepEqual(
    root.optionalDependencies,
    Object.fromEntries(Object.keys(PLATFORMS).map((suffix) => [`@rustleaks/binding-${suffix}`, version])),
  );
  assert.equal(root.dependencies, undefined);
  assert.equal(root.scripts, undefined);
  for (const [suffix, selector] of Object.entries(PLATFORMS)) {
    const manifest = packages.get(`@rustleaks/binding-${suffix}`)?.manifest;
    assert.ok(manifest);
    assert.equal(manifest.version, version);
    assert.deepEqual(manifest.os, [selector.os]);
    assert.deepEqual(manifest.cpu, [selector.cpu]);
    assert.deepEqual(manifest.libc, selector.libc ? [selector.libc] : undefined);
    assert.equal(manifest.main, "rustleaks.node");
    // A newer Node must never make npm leave the addon out.
    assert.equal(manifest.engines, undefined);
    assert.equal(manifest.scripts, undefined);
  }
});

// The flags of the install for this system. npm decides the C library from
// the host, such as its /usr/bin/ldd, not from the Node that runs it. The
// musl CI lanes run a musl Node on a glibc Ubuntu host, where npm would pick
// the glibc package, so on musl the test names the C library. These lanes
// cannot test npm's own detection of musl; the release demo on Alpine does.
function hostFlags() {
  return host.endsWith("-musl") ? ["--libc=musl"] : [];
}

test("npm installs rustleaks and only the platform package of this system", async (t) => {
  const project = install(hostFlags());
  assert.deepEqual(bindings(project), [`binding-${host}`]);
  assert.deepEqual(downloaded().sort(), [`@rustleaks/binding-${host}`, "rustleaks"].sort());
  for (const name of ["rustleaks", `@rustleaks/binding-${host}`]) {
    const manifest = JSON.parse(fs.readFileSync(path.join(project, "node_modules", name, "package.json"), "utf8"));
    assert.equal(manifest.version, version);
  }

  await t.test("a CommonJS program scans", (subtest) => {
    copy("program.cjs", project);
    const output = check(run(process.execPath, ["program.cjs"], project), "program.cjs");
    assert.match(output, /^found aws-access-token on line 1 with \d+ rules loaded\n$/);
    subtest.diagnostic(output.trim());
  });

  await t.test("an ES module imports every export by name", () => {
    const listed = check(
      run(process.execPath, ["-p", 'JSON.stringify(Object.keys(require("rustleaks")))'], project),
      "listing the exports",
    );
    const names = JSON.parse(listed).filter((name) => name !== "default");
    assert.deepEqual([...names].sort(), EXPORTS);
    const program = [
      `import { ${EXPORTS.join(", ")} } from "rustleaks";`,
      `const values = { ${EXPORTS.join(", ")} };`,
      "for (const [name, value] of Object.entries(values)) {",
      '  if (value === undefined) throw new Error(`export ${name} is undefined`);',
      "}",
      "const engine = await createEngine();",
      'const input = \'string AWSToken = "AKIA\' + \'LALEMEL33243OLIB";\\n\';',
      "const result = await engine.scanText(input);",
      "await engine.close();",
      'if (!result.findings.some((finding) => finding.ruleId === "aws-access-token")) throw new Error("no finding");',
      "console.log(Object.keys(values).length);",
      "",
    ].join("\n");
    fs.writeFileSync(path.join(project, "program.mjs"), program);
    const output = check(run(process.execPath, ["program.mjs"], project), "program.mjs");
    assert.equal(output, `${EXPORTS.length}\n`);
  });

  for (const compiler of required("RUSTLEAKS_TYPESCRIPT_VERSIONS").split(" ")) {
    const entry = tools[`typescript-${compiler}`];
    await t.test(`TypeScript ${compiler} type checks a program`, { skip: entry ? false : "not on this platform" }, () => {
      const checked = path.join(work, `typescript-${compiler}`);
      copyTree(project, checked);
      copyTree(path.dirname(locate(tools["types-node"])), path.join(checked, "node_modules", "@types", "node"));
      copyTree(path.dirname(locate(tools["undici-types"])), path.join(checked, "node_modules", "undici-types"));
      copy("program.ts", checked);
      copy("program.mts", checked);
      fs.writeFileSync(
        path.join(checked, "tsconfig.json"),
        `${JSON.stringify(
          {
            compilerOptions: { module: "nodenext", noEmit: true, strict: true, target: "es2022", types: ["node"] },
            files: ["program.ts", "program.mts"],
          },
          null,
          2,
        )}\n`,
      );
      const tsc = locate(entry);
      const args = ["--project", "tsconfig.json", "--pretty", "false"];
      const native = compiler.startsWith("7.");
      check(run(native ? tsc : process.execPath, native ? args : [tsc, ...args], checked), `tsc ${compiler}`);
    });
  }
});

test("without optional dependencies, createEngine names the missing package", () => {
  const project = install(["--omit=optional"]);
  assert.deepEqual(bindings(project), []);
  copy("failure.cjs", project);
  const error = JSON.parse(check(run(process.execPath, ["failure.cjs"], project), "failure.cjs"));
  assert.equal(error.code, "ERR_RUSTLEAKS_LIBRARY");
  assert.equal(error.kind, "packageMissing");
  assert.equal(error.isRustleaksError, true);
  assert.ok(error.message.includes(`@rustleaks/binding-${host}`), error.message);
  // The message names the cause and the fix.
  assert.ok(error.message.includes("--omit=optional"), error.message);
});

for (const other of otherSuffixes(host)) {
  test(`with the package of ${other}, createEngine names the expected and the found package`, () => {
    const selector = PLATFORMS[other];
    const flags = [`--os=${selector.os}`, `--cpu=${selector.cpu}`];
    if (selector.libc) {
      flags.push(`--libc=${selector.libc}`);
    }
    const project = install(flags);
    assert.deepEqual(bindings(project), [`binding-${other}`]);
    copy("failure.cjs", project);
    const error = JSON.parse(check(run(process.execPath, ["failure.cjs"], project), "failure.cjs"));
    assert.equal(error.code, "ERR_RUSTLEAKS_LIBRARY");
    assert.equal(error.kind, "packageMissing");
    assert.ok(error.message.includes(`@rustleaks/binding-${host}`), error.message);
    assert.ok(error.message.includes(`@rustleaks/binding-${other}`), error.message);
    // The message says why and how to install for this system.
    assert.ok(error.message.includes("installed on another system"), error.message);
    assert.ok(error.message.includes(`--os=${process.platform} --cpu=${process.arch}`), error.message);
    if (other.replace(/-(gnu|musl)$/, "") === host.replace(/-(gnu|musl)$/, "")) {
      assert.ok(error.message.includes(`This Node uses ${host.endsWith("-musl") ? "musl" : "glibc"}`), error.message);
    }
  });
}
