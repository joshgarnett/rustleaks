"use strict";

// The guide and the declarations: the guide's examples and the example
// programs run, the README is the guide's generated copy, the guide installs
// the package version, the troubleshooting table holds the loader's
// messages, and every export, member and option has a doc comment.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const {
  awsKey,
  installedPackage,
  load,
  packageDir,
  packageVersion,
  runNode,
  runfiles,
  temporaryDirectory,
} = require("./support.cjs");

load();
const loader = require(path.join(packageDir, "loader.js"));

const docs = runfiles("RUSTLEAKS_TEST_DOCS");
const docPath = (name) => {
  const found = docs.filter((file) => path.basename(file) === name);
  assert.equal(found.length, 1, `RUSTLEAKS_TEST_DOCS has ${found.length} files named ${name}`);
  return found[0];
};
const guide = fs.readFileSync(docPath("node.md"), "utf8");
const readme = require(runfiles("RUSTLEAKS_TEST_README_SCRIPT")[0]);
const manifest = JSON.parse(fs.readFileSync(path.join(packageDir, "package.json"), "utf8"));

/** The code blocks of a Markdown text with the given language. */
function blocks(text, language) {
  return [...text.matchAll(new RegExp(`^\`\`\`${language}\\n(.*?)^\`\`\`$`, "gms"))].map((match) => match[1]);
}

// One installed copy for the programs of this file.
let installed;
test.before(() => {
  installed = installedPackage();
});

test("the guide's JavaScript examples run", async () => {
  const examples = blocks(guide, "js");
  assert.ok(examples.length >= 8, `${examples.length} examples`);
  for (const [index, code] of examples.entries()) {
    const commonjs = /\brequire\(|module\.exports/.test(code);
    const file = path.join(installed.directory, `guide-${index + 1}.${commonjs ? "cjs" : "mjs"}`);
    fs.writeFileSync(file, code);
    const child = await runNode([file], { cwd: installed.directory, packagePath: installed.packageDir });
    assert.equal(child.stderr, "", `guide example ${index + 1}:\n${code}`);
    assert.equal(child.code, 0, `guide example ${index + 1}`);
  }
});

test("the README is the generated guide", () => {
  const current = fs.readFileSync(docPath("README.md"), "utf8");
  // A plain check, so that a failure prints the fix, not both files.
  assert.ok(current === readme.render(guide), "bindings/node/README.md is out of date; run bazelisk run //bindings/node:readme");
  // The package's README is the same file.
  assert.equal(fs.readFileSync(path.join(packageDir, "README.md"), "utf8"), current);
});

test("the README transform", () => {
  const text =
    "# Using it\n\nSee [rules](built-in-rules.md#list), [errors](#errors)," +
    " [code](../../bindings/node/examples/) and [site](https://example.com/).\n\n" +
    "<!-- npm-readme: skip -->\nOnly in the guide.\n<!-- npm-readme: end skip -->\n\n" +
    "```js\nx = [1](2)\n\n\ny = 1\n```\n";
  const rendered = readme.render(text);
  const base = "https://github.com/joshgarnett/rustleaks";
  assert.ok(rendered.startsWith(`${readme.HEADER}\n# rustleaks for Node.js\n\n`));
  assert.ok(rendered.includes(`[rules](${base}/blob/main/docs/user/built-in-rules.md#list)`));
  assert.ok(rendered.includes(`[errors](${base}/blob/main/docs/user/node.md#errors)`));
  assert.ok(rendered.includes(`[code](${base}/tree/main/bindings/node/examples/)`));
  assert.ok(rendered.includes("[site](https://example.com/)"));
  assert.ok(!rendered.includes("Only in the guide"));
  assert.ok(!rendered.split("```js")[0].includes("\n\n\n"));
  assert.ok(rendered.includes("```js\nx = [1](2)\n\n\ny = 1\n```\n"));
  assert.ok(rendered.endsWith(readme.LICENSE));
  for (const broken of [
    "no title\n",
    "# T\n<!-- npm-readme: skip -->\n",
    "# T\n<!-- npm-readme: end skip -->\n",
    "# T\n[x](../../../outside.md)\n",
  ]) {
    assert.throws(() => readme.render(broken), Error, broken);
  }
  // The guide's links all become absolute.
  for (const [, target] of readme.render(guide).matchAll(/\]\(([^)\s]+)\)/g)) {
    assert.match(target, /^https:\/\//, target);
  }
});

test("the guide installs the package version", () => {
  const pins = [...guide.matchAll(/rustleaks@([^\s`)]+)/g)].map((match) => match[1]);
  const versions = pins.filter((pin) => pin !== "next");
  assert.ok(versions.length >= 4, `${versions.length} pinned installs`);
  assert.deepEqual([...new Set(versions)], [packageVersion]);
  assert.ok(pins.includes("next"), "the guide names the next dist-tag");
});

test("the manifest has the layout that the platform packages expect", () => {
  assert.equal(manifest.name, "rustleaks");
  assert.equal(manifest.version, packageVersion);
  assert.equal(manifest.main, "index.js");
  assert.equal(manifest.types, "index.d.ts");
  assert.equal(manifest.type, "commonjs");
  assert.deepEqual(manifest.engines, { node: ">=24" });
  assert.deepEqual(manifest.peerDependenciesMeta, { "@types/node": { optional: true } });
  assert.equal(manifest.dependencies, undefined);
  assert.equal(manifest.scripts, undefined);
  assert.deepEqual(
    manifest.optionalDependencies,
    Object.fromEntries(loader.SUFFIXES.map((suffix) => [`@rustleaks/binding-${suffix}`, packageVersion])),
  );
  // Every file of the package matches the files allowlist.
  const patterns = manifest.files.map((entry) => new RegExp(`^${entry.replaceAll(".", "\\.").replaceAll("*", "[^/]*")}$`));
  for (const name of fs.readdirSync(packageDir)) {
    if (name !== "package.json") {
      assert.ok(
        patterns.some((pattern) => pattern.test(name)),
        `${name} is not in files`,
      );
    }
  }
});

test("the troubleshooting table starts each loader message as the loader writes it", () => {
  const fake = (overrides) => ({
    platform: "linux",
    arch: "x64",
    readExecutable: (offset, length) => elf.subarray(offset, offset + length),
    requirePackage() {
      throw Object.assign(new Error("Cannot find module '@rustleaks/binding-linux-x64-gnu'"), { code: "MODULE_NOT_FOUND" });
    },
    packageInstalled: () => false,
    version: packageVersion,
    ...overrides,
  });
  // A 64-bit ELF header with one PT_INTERP entry for glibc, or none.
  const interpreter = (name) => {
    const header = Buffer.alloc(64 + 56);
    header.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
    header.writeBigUInt64LE(64n, 32);
    header.writeUInt16LE(56, 54);
    header.writeUInt16LE(name === undefined ? 0 : 1, 56);
    if (name === undefined) {
      return header;
    }
    const text = Buffer.from(`${name}\0`);
    header.writeUInt32LE(3, 64);
    header.writeBigUInt64LE(120n, 64 + 8);
    header.writeBigUInt64LE(BigInt(text.length), 64 + 32);
    return Buffer.concat([header, text]);
  };
  let elf = interpreter("/lib64/ld-linux-x86-64.so.2");
  const messages = [
    loader.loadFrom(fake()),
    loader.loadFrom(fake({ packageInstalled: (suffix) => suffix === "darwin-arm64" })),
    loader.loadFrom(fake({ platform: "freebsd" })),
    loader.loadFrom(fake({ requirePackage: () => "./file.node" })),
    loader.loadFrom(fake({ requirePackage: () => Object.assign(new Error("dlopen failed"), { code: "ERR_DLOPEN_FAILED" }) })),
    loader.loadFrom(fake({ platform: "win32", requirePackage: () => ({ missingNodeApi: "napi_create_external" }) })),
    loader.loadFrom(fake({ platform: "win32", requirePackage: () => ({}) })),
  ];
  elf = interpreter(undefined);
  messages.push(loader.loadFrom(fake()));
  elf = interpreter("/lib/ld-musl-x86_64.so.1");
  messages.push(
    loader.loadFrom(
      fake({
        packageInstalled: (suffix) => suffix === "linux-x64-gnu",
        requirePackage() {
          throw Object.assign(new Error("Cannot find module '@rustleaks/binding-linux-x64-musl'"), { code: "MODULE_NOT_FOUND" });
        },
      }),
    ),
  );
  // The libc case starts as the copied case does; its own sentence is checked below.
  for (const error of messages.slice(0, -1)) {
    assert.ok(error instanceof Error, String(error));
    // The first sentence, or up to the first colon for a message that
    // continues with Node's own error.
    const start = error.message.split(/(?<=\.) |(?<=:) /)[0];
    assert.ok(guide.includes(start), `the guide lacks: ${start}`);
  }
  const libc = messages.at(-1).message.match(/This Node uses musl, and the package found is for glibc\./);
  assert.ok(libc && guide.includes(libc[0]));
  const version = loader.checkAddon({ version: "0.3.0-alpha.1", nativeAbi: 1, resultFormat: 1 }, "@rustleaks/binding-linux-x64-gnu", packageVersion);
  assert.ok(guide.includes(version.message.split(". ")[0]), version.message);
});

test("every export, member and option of the declarations has a doc comment", () => {
  // The pinned TypeScript 6.0.3 compiler, a data dependency of this test.
  const root = path.resolve(process.env.RUNFILES_DIR || process.env.TEST_SRCDIR);
  const repository = fs.readdirSync(root).filter((name) => name.endsWith("npm_typescript_6_0_3"));
  assert.equal(repository.length, 1, "one TypeScript 6.0.3 repository in the runfiles");
  const ts = require(path.join(root, repository[0], "lib", "typescript.js"));
  const declarations = fs.readdirSync(packageDir).filter((name) => name.endsWith(".d.ts"));
  assert.deepEqual(declarations.sort(), ["engine.d.ts", "errors.d.ts", "index.d.ts", "loader.d.ts", "options.d.ts", "result.d.ts", "types.d.ts"]);
  const program = ts.createProgram(
    declarations.map((name) => path.join(packageDir, name)),
    { noEmit: true, types: [], lib: ["lib.es2024.d.ts", "lib.esnext.disposable.d.ts"], strict: true, module: ts.ModuleKind.NodeNext },
  );
  const checker = program.getTypeChecker();
  const missing = [];
  const documented = (symbol) => symbol.getDocumentationComment(checker).length > 0;
  const own = (symbol) => (symbol.declarations ?? []).some((declaration) => declaration.getSourceFile().fileName.startsWith(packageDir));
  const index = program.getSourceFile(path.join(packageDir, "index.d.ts"));
  const exported = checker.getExportsOfModule(checker.getSymbolAtLocation(index));
  const names = [];
  // Every declaration file exports only what index.d.ts exports, or nothing.
  for (const name of declarations) {
    const file = program.getSourceFile(path.join(packageDir, name));
    const symbol = checker.getSymbolAtLocation(file);
    for (const each of symbol === undefined ? [] : checker.getExportsOfModule(symbol)) {
      const target = each.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(each) : each;
      if (!documented(target)) {
        missing.push(`${name} ${each.name}`);
      }
    }
  }
  for (const alias of exported) {
    const symbol = alias.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(alias) : alias;
    names.push(alias.name);
    if (!documented(symbol)) {
      missing.push(alias.name);
    }
    if (symbol.flags & (ts.SymbolFlags.Interface | ts.SymbolFlags.Class)) {
      const type = checker.getDeclaredTypeOfSymbol(symbol);
      for (const member of checker.getPropertiesOfType(type)) {
        if (own(member) && !documented(member)) {
          missing.push(`${alias.name}.${member.name}`);
        }
      }
      if (symbol.flags & ts.SymbolFlags.Class) {
        for (const signature of checker.getTypeOfSymbol(symbol).getConstructSignatures()) {
          if (signature.getDocumentationComment(checker).length === 0) {
            missing.push(`new ${alias.name}`);
          }
        }
      }
    }
  }
  assert.deepEqual(missing, []);
  // Each option says its default.
  for (const name of ["Budget", "DetectionOptions", "EngineOptions", "ScanOptions"]) {
    const symbol = checker.getAliasedSymbol(exported.find((each) => each.name === name));
    for (const member of checker.getPropertiesOfType(checker.getDeclaredTypeOfSymbol(symbol))) {
      const text = ts.displayPartsToString(member.getDocumentationComment(checker));
      assert.match(text, /Default:/, `${name}.${member.name}`);
      assert.ok(guide.includes(`\`${member.name}\``), `the guide names the option ${member.name}`);
    }
  }
  // The guide names every export that is a value or a public type.
  for (const name of names) {
    if (!name.endsWith("Details")) {
      assert.ok(guide.includes(name), `the guide names ${name}`);
    }
  }
});

test("the example programs run", async () => {
  const examples = Object.fromEntries(runfiles("RUSTLEAKS_TEST_EXAMPLES").map((file) => [path.basename(file, ".mjs"), file]));
  assert.deepEqual(Object.keys(examples).sort(), ["cancel_scans", "custom_rules", "safe_logging", "scan_file", "scan_tree", "untrusted_input"]);
  const run = (name, args = [], input = undefined) => {
    const file = path.join(installed.directory, `${name}.mjs`);
    fs.copyFileSync(examples[name], file);
    return runNode([file, ...args], { cwd: installed.directory, packagePath: installed.packageDir, input });
  };
  const folder = temporaryDirectory("tree-");
  const secret = `aws_access_key_id = ${awsKey()}\n`;
  fs.mkdirSync(path.join(folder, "config"));
  fs.mkdirSync(path.join(folder, ".git"));
  fs.writeFileSync(path.join(folder, "config", "app.env"), secret);
  fs.writeFileSync(path.join(folder, ".git", "config"), secret);
  fs.writeFileSync(path.join(folder, "clean.txt"), "nothing here\n");
  const file = path.join(folder, "config", "app.env");

  let child = await run("scan_file", [file]);
  assert.deepEqual([child.code, child.stderr], [1, ""]);
  assert.equal(child.stdout, `${file}:1:21: aws-access-token\n`);
  assert.ok(!child.stdout.includes(awsKey()));
  child = await run("scan_file", ["-"], "nothing\n");
  assert.deepEqual([child.code, child.stdout, child.stderr], [0, "", ""]);
  // Standard input is scanned as bytes: two bytes that are not UTF-8 move
  // the column by two, not by the six of two replacement characters.
  child = await run("scan_file", ["-"], Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(secret)]));
  assert.deepEqual([child.code, child.stdout, child.stderr], [1, "-:1:23: aws-access-token\n", ""]);
  child = await run("scan_file", [path.join(folder, "missing")]);
  assert.equal(child.code, 2);
  assert.match(child.stderr, /^cannot read /);
  child = await run("scan_file", []);
  assert.equal(child.code, 2);

  child = await run("scan_tree", [folder]);
  assert.deepEqual([child.code, child.stderr], [1, ""]);
  assert.equal(child.stdout, `${file}:1: aws-access-token\n`);

  child = await run("untrusted_input", ["-"], `${secret.trimEnd()} # rustleaks:allow\n`);
  assert.equal(child.code, 1, child.stderr);
  assert.equal(child.stdout, "line 1: aws-access-token\n");
  // The count depends on the built-in rules; the allow comment is ignored,
  // so the scan made at least the one record that it reports.
  assert.match(child.stderr, /^finding records used: [1-9]\d*\n$/);
  child = await run("untrusted_input", ["-"], secret.repeat(1_001));
  assert.equal(child.code, 3, child.stderr);
  assert.equal(child.stderr, "incomplete: the findingRecords budget ran out\n");
  child = await run("untrusted_input", ["-"], "x".repeat(1_000_001));
  assert.equal(child.code, 2);
  assert.equal(child.stderr, "rejected: the input is longer than 1000000 bytes\n");

  child = await run("custom_rules");
  assert.deepEqual([child.code, child.stderr], [0, ""]);
  assert.match(child.stdout, /^\d+ rules, with example-marker: true\n1 rule: example-marker on line 1\nunknown rule: ruleSelection\n$/);

  child = await run("safe_logging");
  assert.deepEqual([child.code, child.stderr], [0, ""]);
  assert.ok(!child.stdout.includes("ABCD"), child.stdout);
  assert.match(child.stdout, /^Finding \{\n {2}ruleId: 'example-marker'/);
  assert.ok(child.stdout.endsWith("app.env:1 example-marker\nMARK-REDACTED\n"), child.stdout);

  child = await run("cancel_scans");
  assert.deepEqual([child.code, child.stderr], [0, ""]);
  assert.match(child.stdout, /^(cancelled: stopped by the example|the scan completed before the abort)\n(timed out: the scan did not finish within 10 ms|the scan completed within the timeout)\n$/);
});
