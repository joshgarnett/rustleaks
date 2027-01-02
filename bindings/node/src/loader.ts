// Finds and loads the native addon. createEngine calls it, so importing the
// package never fails. The addon is in one platform package per system,
// @rustleaks/binding-<suffix>, whose main file is the addon, and it is
// loaded with one of eight literal require calls so that bundlers can
// follow them. On Linux the ELF interpreter of the Node executable tells
// glibc from musl.

import * as fs from "node:fs";
import * as path from "node:path";

import { LibraryError, type LibraryErrorKind } from "./errors";
import { RESULT_FORMAT } from "./result";

/** The version of the addon interface that this code calls. @internal */
export const NATIVE_ABI = 3;

/**
 * The version of this package, such as `"0.3.0-alpha.1"`. The native addon
 * that it loads has the same version.
 */
export const version: string = (require("./package.json") as { version: string }).version;

/** A failure that the addon reports: a C ABI status and a message. @internal */
export interface NativeFailure {
  readonly status: number;
  readonly message: string;
}

/** Opaque handles that the addon makes. @internal */
export type EngineHandle = { readonly __engine: unique symbol };
/** @internal */
export type InputHandle = { readonly __input: unique symbol };
/** @internal */
export type CancelHandle = { readonly __cancel: unique symbol };

/** A rule as engineInfo returns it. @internal */
export interface NativeRule {
  readonly id: string;
  readonly description: string;
  readonly tags: string[];
  readonly keywords: string[];
}

/** The functions and constants of the addon. @internal */
export interface Addon {
  /**
   * Set instead of everything else when the addon found a Node-API
   * function missing from the process on Windows: the name of the first
   * missing function.
   */
  readonly missingNodeApi?: string;
  readonly version: string;
  readonly nativeAbi: number;
  readonly resultFormat: number;
  readonly builtinRulesSha256: string;
  engineNew(
    config: string | Uint8Array | undefined,
    rules: string[] | undefined,
    options: Float64Array,
    ignoreFiles: (string | Uint8Array)[] | undefined,
    baseline: string | Uint8Array | undefined,
  ): Promise<EngineHandle>;
  engineInfo(engine: EngineHandle): { workers: number; maxInputBytes: number; maxResultBytes: number; rules: NativeRule[] };
  engineClose(engine: EngineHandle): Promise<undefined>;
  inputNew(bytes: Uint8Array): InputHandle;
  inputFree(input: InputHandle): undefined;
  cancelNew(): CancelHandle;
  cancelSet(cancel: CancelHandle): undefined;
  scan(
    engine: EngineHandle,
    input: string | InputHandle,
    path: string | Uint8Array | undefined,
    overrides: Float64Array | undefined,
    cancel: CancelHandle | undefined,
    msLeft: number | undefined,
  ): Promise<ArrayBuffer>;
}

/** The suffixes of the eight platform packages. @internal */
export const SUFFIXES = [
  "darwin-arm64",
  "darwin-x64",
  "linux-arm64-gnu",
  "linux-arm64-musl",
  "linux-x64-gnu",
  "linux-x64-musl",
  "win32-arm64-msvc",
  "win32-x64-msvc",
] as const;

/** A platform package suffix. @internal */
export type Suffix = (typeof SUFFIXES)[number];

// One literal require per package, so that bundlers see each one.
function requirePackage(suffix: Suffix): unknown {
  switch (suffix) {
    case "darwin-arm64":
      return require("@rustleaks/binding-darwin-arm64");
    case "darwin-x64":
      return require("@rustleaks/binding-darwin-x64");
    case "linux-arm64-gnu":
      return require("@rustleaks/binding-linux-arm64-gnu");
    case "linux-arm64-musl":
      return require("@rustleaks/binding-linux-arm64-musl");
    case "linux-x64-gnu":
      return require("@rustleaks/binding-linux-x64-gnu");
    case "linux-x64-musl":
      return require("@rustleaks/binding-linux-x64-musl");
    case "win32-arm64-msvc":
      return require("@rustleaks/binding-win32-arm64-msvc");
    case "win32-x64-msvc":
      return require("@rustleaks/binding-win32-x64-msvc");
  }
}

// Whether a platform package is installed where require would look for it,
// without loading it or naming it to a bundler.
function packageInstalled(suffix: Suffix): boolean {
  return module.paths.some((directory) => fs.existsSync(path.join(directory, "@rustleaks", `binding-${suffix}`, "package.json")));
}

/** What the loader reads from the running process and the file system. @internal */
export interface LoaderHost {
  readonly platform: string;
  readonly arch: string;
  /** Reads `length` bytes of the Node executable from `offset`. */
  readonly readExecutable: (offset: number, length: number) => Uint8Array;
  readonly requirePackage: (suffix: Suffix) => unknown;
  readonly packageInstalled: (suffix: Suffix) => boolean;
  readonly version: string;
}

// The largest program header table that the loader reads. A real one has
// tens of entries; a malformed header could ask for up to 4 GiB.
const MAX_PROGRAM_HEADERS = 1 << 20;

/**
 * Returns the ELF interpreter of an executable, such as
 * `/lib/ld-musl-x86_64.so.1`, or `undefined` when it has none, as a
 * static executable. Throws an Error when the bytes are not an ELF file.
 *
 * @internal
 */
export function elfInterpreter(read: (offset: number, length: number) => Uint8Array): string | undefined {
  const ident = read(0, 64);
  if (ident.length < 52 || ident[0] !== 0x7f || ident[1] !== 0x45 || ident[2] !== 0x4c || ident[3] !== 0x46) {
    throw new Error("it is not an ELF file");
  }
  const wide = ident[4] === 2;
  if (!wide && ident[4] !== 1) {
    throw new Error(`it has an unknown ELF class ${ident[4]}`);
  }
  if (ident[5] !== 1 && ident[5] !== 2) {
    throw new Error(`it has an unknown ELF byte order ${ident[5]}`);
  }
  const little = ident[5] === 1;
  if (wide && ident.length < 64) {
    throw new Error("its ELF header is cut short");
  }
  const view = (bytes: Uint8Array) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const header = view(ident);
  const word = (data: DataView, at: number) => (wide ? Number(data.getBigUint64(at, little)) : data.getUint32(at, little));
  const tableOffset = word(header, wide ? 32 : 28);
  const entrySize = header.getUint16(wide ? 54 : 42, little);
  const entries = header.getUint16(wide ? 56 : 44, little);
  const minimum = wide ? 56 : 32;
  if (entries === 0) {
    return undefined;
  }
  if (entrySize < minimum) {
    throw new Error(`its program header entries are ${entrySize} bytes, fewer than ${minimum}`);
  }
  if (entrySize * entries > MAX_PROGRAM_HEADERS) {
    throw new Error(`its program header table is ${entrySize * entries} bytes, more than ${MAX_PROGRAM_HEADERS}`);
  }
  const table = read(tableOffset, entrySize * entries);
  if (table.length < entrySize * entries) {
    throw new Error("its program header table is cut short");
  }
  const entriesView = view(table);
  for (let index = 0; index < entries; index += 1) {
    const at = index * entrySize;
    const type = entriesView.getUint32(at, little);
    if (type !== 3) {
      continue;
    }
    const offset = word(entriesView, at + (wide ? 8 : 4));
    const size = word(entriesView, at + (wide ? 32 : 16));
    if (size === 0 || size > 4096) {
      throw new Error(`its interpreter name is ${size} bytes`);
    }
    const name = read(offset, size);
    if (name.length < size) {
      throw new Error("its interpreter name is cut short");
    }
    const end = name.indexOf(0);
    return Buffer.from(name.subarray(0, end === -1 ? name.length : end)).toString("latin1");
  }
  return undefined;
}

function failure(kind: LibraryErrorKind, message: string, cause?: unknown): LibraryError {
  return new LibraryError(message, cause === undefined ? { kind } : { kind, cause });
}

/**
 * The error for a Node older than 24, or undefined. createEngine checks it
 * first, so importing the package works on an older Node and only
 * createEngine rejects.
 *
 * @internal
 */
export function unsupportedNode(nodeVersion: string): LibraryError | undefined {
  const major = Number.parseInt(nodeVersion, 10);
  if (major >= 24) {
    return undefined;
  }
  return failure("unsupportedPlatform", `rustleaks needs Node.js 24 or later, and this is Node.js ${nodeVersion}`);
}

const REINSTALL = "Run npm install (or your package manager's install) again on this system, with optional dependencies";

/** The platform package suffix for this system, or the error that explains why there is none. @internal */
export function platformSuffix(host: LoaderHost): Suffix | LibraryError {
  const system = `${host.platform} ${host.arch}`;
  const unsupported = (detail: string) =>
    failure(
      "unsupportedPlatform",
      `rustleaks has no native addon for ${detail}. It supports Linux (glibc or musl), macOS and Windows on x64 and arm64; use the rustleaks command on other systems`,
    );
  if (host.arch !== "x64" && host.arch !== "arm64") {
    return unsupported(system);
  }
  switch (host.platform) {
    case "darwin":
      return `darwin-${host.arch}`;
    case "win32":
      return `win32-${host.arch}-msvc`;
    case "linux":
      break;
    default:
      return unsupported(system);
  }
  let interpreter: string | undefined;
  try {
    interpreter = elfInterpreter(host.readExecutable);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return failure(
      "unsupportedPlatform",
      `rustleaks cannot tell whether this Node uses glibc or musl: reading process.execPath failed: ${detail}`,
      error,
    );
  }
  if (interpreter === undefined) {
    return unsupported(`a Node executable with no ELF interpreter (a static build) on ${system}`);
  }
  const base = interpreter.slice(interpreter.lastIndexOf("/") + 1);
  if (base.startsWith("ld-musl-")) {
    return `linux-${host.arch}-musl`;
  }
  if (base.startsWith("ld-linux")) {
    return `linux-${host.arch}-gnu`;
  }
  return unsupported(`a Node executable whose ELF interpreter ${JSON.stringify(interpreter)} is neither glibc nor musl, on ${system}`);
}

function isModuleNotFound(error: unknown, name: string): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    (error as { code?: unknown }).code === "MODULE_NOT_FOUND" &&
    String((error as { message?: unknown }).message).includes(name)
  );
}

/**
 * Checks a loaded addon: first for a Node-API function missing on Windows,
 * then its version constants.
 *
 * @internal
 */
export function checkAddon(addon: unknown, name: string, expected: string, platform: string = process.platform): Addon | LibraryError {
  const module = addon as Partial<Addon> | null;
  if (typeof addon === "object" && module !== null && typeof module.missingNodeApi === "string") {
    return failure(
      "load",
      `${name} cannot run on this Node, which does not export the Node-API function ${module.missingNodeApi} that the addon needs. ` +
        "rustleaks supports the official Node.js builds",
    );
  }
  // On Windows the addon registers nothing when a Node-API function is
  // missing and it cannot even name it.
  if (platform === "win32" && typeof addon === "object" && module !== null && Object.keys(module).length === 0) {
    return failure(
      "load",
      `${name} has no exports: this Node does not export a Node-API function that the addon needs, or a bundler replaced the addon with a stub. ` +
        "rustleaks supports the official Node.js builds. If a bundler built this program, mark rustleaks as external, for example serverExternalPackages in Next.js",
    );
  }
  if (
    typeof addon !== "object" ||
    module === null ||
    (module.version === undefined && module.nativeAbi === undefined && module.resultFormat === undefined)
  ) {
    return failure(
      "load",
      `${name} did not load as a Node-API addon: it has no version constants. If a bundler built this program, it replaced the addon; ` +
        "mark rustleaks as external, for example serverExternalPackages in Next.js",
    );
  }
  if (module.version !== expected || module.nativeAbi !== NATIVE_ABI || module.resultFormat !== RESULT_FORMAT) {
    return failure(
      "version",
      `${name} is version ${String(module.version)} (native ABI ${String(module.nativeAbi)}, result format ${String(module.resultFormat)}), ` +
        `but the rustleaks package is version ${expected} (native ABI ${NATIVE_ABI}, result format ${RESULT_FORMAT}). ` +
        `Install the same version of both: npm install rustleaks@${expected}`,
    );
  }
  return module as Addon;
}

/** Loads the addon for this system, or returns the error that explains why it cannot. @internal */
export function loadFrom(host: LoaderHost): Addon | LibraryError {
  const suffix = platformSuffix(host);
  if (suffix instanceof LibraryError) {
    return suffix;
  }
  const name = `@rustleaks/binding-${suffix}`;
  let addon: unknown;
  try {
    addon = host.requirePackage(suffix);
  } catch (error) {
    if (!isModuleNotFound(error, name)) {
      return failure("load", `${name} is installed but its addon cannot load: ${error instanceof Error ? error.message : String(error)}`, error);
    }
    const found = SUFFIXES.filter((other) => other !== suffix && host.packageInstalled(other));
    if (found.length > 0) {
      const others = found.map((other) => `@rustleaks/binding-${other}`).join(", ");
      const system = (each: string) => each.replace(/-(gnu|musl)$/, "");
      const libc = found.some((other) => other !== suffix && system(other) === system(suffix))
        ? ` This Node uses ${suffix.endsWith("-musl") ? "musl" : "glibc"}, and the package found is for ${suffix.endsWith("-musl") ? "glibc" : "musl"}.`
        : "";
      return failure(
        "packageMissing",
        `rustleaks needs ${name} on this system, but found only ${others}: node_modules was installed on another system and copied here.${libc} ` +
          `${REINSTALL}, or install for this system in the build (for example npm install --os=${host.platform} --cpu=${host.arch}` +
          `${suffix.startsWith("linux-") ? ` --libc=${suffix.endsWith("-musl") ? "musl" : "glibc"}` : ""}).`,
        error,
      );
    }
    return failure(
      "packageMissing",
      `rustleaks needs ${name}, which is not installed. It is an optional dependency: an install with --omit=optional, --no-optional or ` +
        `--ignore-optional leaves it out. ${REINSTALL}. If a bundler built this program, mark rustleaks as external so that the package can find it.`,
      error,
    );
  }
  return checkAddon(addon, name, host.version, host.platform);
}

function readExecutable(offset: number, length: number): Uint8Array {
  const descriptor = fs.openSync(process.execPath, "r");
  try {
    const bytes = Buffer.alloc(length);
    const read = fs.readSync(descriptor, bytes, 0, length, offset);
    return bytes.subarray(0, read);
  } finally {
    fs.closeSync(descriptor);
  }
}

let loaded: Addon | undefined;

/**
 * The addon, loaded once per copy of the package. Throws a LibraryError
 * when it cannot load, and tries again on the next call, as `require` does
 * after a failed load.
 *
 * @internal
 */
export function loadAddon(): Addon {
  if (loaded === undefined) {
    const result = loadFrom({
      platform: process.platform,
      arch: process.arch,
      readExecutable,
      requirePackage,
      packageInstalled,
      version,
    });
    if (result instanceof LibraryError) {
      throw result;
    }
    loaded = result;
  }
  return loaded;
}

/**
 * Returns the SHA-256 of the built-in rules, as 64 lowercase hex
 * characters. It changes whenever the text of a built-in rule changes,
 * including its regex, entropy, keywords and allowlists, and stays the same
 * when only the engine changes. A program that uses the built-in rules,
 * with no config or with `[extend] useDefault = true`, can compare it with
 * a value recorded in a test to notice when a new version changes them. The
 * changelog lists those changes under Default rule changes.
 *
 * It loads the addon, as `createEngine` does, and throws a
 * {@link LibraryError} when that fails.
 */
export function builtinRulesSha256(): string {
  return loadAddon().builtinRulesSha256;
}

/**
 * Makes this copy of the package use an addon that a test loaded itself,
 * such as one that Bazel built, after the same version checks. Not part of
 * the public API: the package's `exports` map hides this module.
 *
 * @internal
 */
export function _useAddonForTests(addon: unknown, name = "the test addon"): void {
  const checked = checkAddon(addon, name, version);
  if (checked instanceof LibraryError) {
    throw checked;
  }
  loaded = checked;
}
