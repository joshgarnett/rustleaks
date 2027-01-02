// Reads and checks the options of createEngine and of each scan. Only own
// properties are read, so a key inherited from a prototype changes
// nothing. Every option is read once, so a getter or a Proxy runs once,
// and before any native call. The checked values cross to the addon as
// numbers in fixed slots of a Float64Array, where NaN means "not set".

import * as os from "node:os";
import { types } from "node:util";

import { TextEncodingError } from "./errors";
import type { Budget, BudgetName } from "./types";

/** The longest path, in UTF-8 bytes. The addon checks the same limit. @internal */
export const MAX_PATH_BYTES = 32_768;

/** The largest worker count that the addon takes. */
const MAX_WORKERS = 256;

/** The default of maxQueuedBytes. @internal */
export const DEFAULT_QUEUED_BYTES = 64 * 1024 * 1024;

/**
 * The slots of the result header. A result buffer is never smaller than
 * the header, so maxResultBytes cannot be below its size. @internal
 */
export const RESULT_HEADER_SLOTS = 20;

/** The smallest maxResultBytes: the size of the result header in bytes. */
const MIN_RESULT_BYTES = RESULT_HEADER_SLOTS * 8;

/** The longest timeout that setTimeout takes. */
const MAX_TIMEOUT_MS = 2_147_483_647;

const DETECTION_SLOTS = 10;
const ENGINE_SLOTS = 13;

// The budget fields, in slot order from slot 4, and the names that the
// result buffer uses for them, from 1.
/** @internal */
export const BUDGET_FIELDS: readonly BudgetName[] = [
  "decodedBytes",
  "workUnits",
  "findingRecords",
  "findingPayloadBytes",
  "collectedSpans",
  "normalizationBytes",
];

const DETECTION_KEYS = ["decodeDepth", "base64Mode", "redaction", "allowComments", "budget"] as const;
const ENGINE_KEYS = new Set<string>([
  ...DETECTION_KEYS,
  "config",
  "rules",
  "ignoreFiles",
  "baseline",
  "workers",
  "maxInputBytes",
  "maxResultBytes",
  "maxQueuedBytes",
]);
const SCAN_KEYS = new Set<string>([...DETECTION_KEYS, "path", "signal", "timeoutMs"]);
const BUDGET_KEYS = new Set<string>(BUDGET_FIELDS);

// Intrinsic getters, so that a subclass or an own property of a typed array
// cannot change what is checked. They are looked up at the first check, not
// at import, so importing works on a Node that lacks one; createEngine
// rejects on such a Node before any check runs.
interface Intrinsics {
  readonly buffer: (this: Uint8Array) => ArrayBufferLike;
  readonly byteLength: (this: Uint8Array) => number;
  readonly detached: (this: ArrayBuffer) => boolean;
  readonly resizable: (this: ArrayBuffer) => boolean;
}

let intrinsics: Intrinsics | undefined;

function getIntrinsics(): Intrinsics {
  if (intrinsics === undefined) {
    const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype) as object;
    intrinsics = {
      buffer: getter(typedArrayPrototype, "buffer") as Intrinsics["buffer"],
      byteLength: getter(typedArrayPrototype, "byteLength") as Intrinsics["byteLength"],
      detached: getter(ArrayBuffer.prototype, "detached") as Intrinsics["detached"],
      resizable: getter(ArrayBuffer.prototype, "resizable") as Intrinsics["resizable"],
    };
  }
  return intrinsics;
}

function getter(prototype: object, name: string): () => unknown {
  const descriptor = Object.getOwnPropertyDescriptor(prototype, name);
  if (descriptor?.get === undefined) {
    throw new Error(`this Node has no ${name} getter`);
  }
  return descriptor.get;
}

/** The type of a value for an error message, without its contents. @internal */
export function describe(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (Array.isArray(value)) {
    return "an array";
  }
  if (typeof value === "object") {
    const name = types.isProxy(value) ? undefined : (Object.getPrototypeOf(value) as { constructor?: { name?: unknown } } | null)?.constructor?.name;
    return typeof name === "string" && name !== "" && name !== "Object" ? `a ${name}` : "an object";
  }
  return typeof value === "undefined" ? "undefined" : `a ${typeof value}`;
}

/**
 * Reads the own known keys of an options object, each once. An inherited
 * key is not read, so a polluted Object.prototype changes no option.
 */
function readOptions(what: string, value: unknown, known: ReadonlySet<string>): Record<string, unknown> {
  // The records that hold the values have no prototype, so a key added to
  // Object.prototype is not read from them either.
  const options = Object.create(null) as Record<string, unknown>;
  if (value === undefined) {
    return options;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new TypeError(`${what} must be an object, not ${describe(value)}`);
  }
  const own: string[] = [];
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key === "symbol") {
      continue;
    }
    if (!known.has(key)) {
      throw new TypeError(`${what} has an unknown option ${JSON.stringify(key)}`);
    }
    own.push(key);
  }
  // Read in the order of the known keys, so that getters run in a fixed
  // order whatever the order of the object's keys.
  for (const key of known) {
    if (own.includes(key)) {
      options[key] = (value as Record<string, unknown>)[key];
    }
  }
  return options;
}

/** A whole number from minimum to maximum. @internal */
export function checkWhole(name: string, value: unknown, minimum: number, maximum: number): number {
  if (typeof value !== "number") {
    throw new TypeError(`${name} must be a number, not ${describe(value)}`);
  }
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    throw new RangeError(`${name} must be a whole number from ${minimum} to ${maximum}, not ${value}`);
  }
  return value;
}

/** A limit: a whole number from 0 to MAX_SAFE_INTEGER, or Infinity. */
function checkLimit(name: string, value: unknown): number {
  if (value === Infinity) {
    return value;
  }
  if (typeof value !== "number") {
    throw new TypeError(`${name} must be a number, not ${describe(value)}`);
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a whole number from 0 to ${Number.MAX_SAFE_INTEGER} or Infinity, not ${value}`);
  }
  return value;
}

function checkBoolean(name: string, value: unknown): boolean {
  if (typeof value !== "boolean") {
    throw new TypeError(`${name} must be a boolean, not ${describe(value)}`);
  }
  return value;
}

/** The UTF-16 index of the first lone surrogate of a string. */
function loneSurrogate(text: string): number {
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        index += 1;
        continue;
      }
      return index;
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) {
      return index;
    }
  }
  return -1;
}

/** Rejects a string that UTF-8 cannot encode without replacement. @internal */
export function checkText(field: string, text: string): void {
  if (!text.isWellFormed()) {
    const index = loneSurrogate(text);
    throw new TextEncodingError(`${field} holds a lone surrogate at index ${index}, which UTF-8 cannot encode`, { field, index });
  }
}

/**
 * Checks that a value is a Uint8Array on an ArrayBuffer that is not
 * detached, shared or resizable, and returns its length.
 *
 * @internal
 */
export function checkBytes(name: string, value: unknown): number {
  if (!types.isUint8Array(value)) {
    throw new TypeError(`${name} must be a Uint8Array, not ${describe(value)}`);
  }
  const { buffer: getBuffer, byteLength: getByteLength, detached: getDetached, resizable: getResizable } = getIntrinsics();
  const buffer = getBuffer.call(value);
  if (types.isSharedArrayBuffer(buffer)) {
    throw new TypeError(`${name} must not be a view on a SharedArrayBuffer`);
  }
  if (getDetached.call(buffer as ArrayBuffer)) {
    throw new TypeError(`${name} is a view on a detached ArrayBuffer`);
  }
  if (getResizable.call(buffer as ArrayBuffer)) {
    throw new TypeError(`${name} must not be a view on a resizable ArrayBuffer`);
  }
  return getByteLength.call(value);
}

/** A copy of checked bytes, on a new ArrayBuffer. @internal */
export function copyBytes(value: Uint8Array): Uint8Array<ArrayBuffer> {
  return Uint8Array.prototype.slice.call(value) as Uint8Array<ArrayBuffer>;
}

/** Detection options and the budget, read and checked. */
interface Detection {
  decodeDepth?: number;
  base64Mode?: number;
  redaction?: number;
  allowComments?: boolean;
  budget?: Partial<Record<BudgetName, number>>;
}

function readBudget(value: unknown): Partial<Record<BudgetName, number>> {
  const fields = readOptions("budget", value as Budget | undefined, BUDGET_KEYS);
  const budget = Object.create(null) as Partial<Record<BudgetName, number>>;
  for (const name of BUDGET_FIELDS) {
    if (fields[name] !== undefined) {
      budget[name] = checkLimit(`budget.${name}`, fields[name]);
    }
  }
  return budget;
}

function readDetection(options: Record<string, unknown>): Detection {
  const detection = Object.create(null) as Detection;
  if (options.decodeDepth !== undefined) {
    detection.decodeDepth = checkWhole("decodeDepth", options.decodeDepth, 0, Number.MAX_SAFE_INTEGER);
  }
  if (options.base64Mode !== undefined) {
    const mode = options.base64Mode;
    if (typeof mode !== "string") {
      throw new TypeError(`base64Mode must be a string, not ${describe(mode)}`);
    }
    if (mode !== "compatible" && mode !== "extended") {
      throw new RangeError('base64Mode must be "compatible" or "extended"');
    }
    detection.base64Mode = mode === "compatible" ? 0 : 1;
  }
  if (options.redaction !== undefined) {
    detection.redaction = checkWhole("redaction", options.redaction, 0, 100);
  }
  if (options.allowComments !== undefined) {
    detection.allowComments = checkBoolean("allowComments", options.allowComments);
  }
  if (options.budget !== undefined) {
    detection.budget = readBudget(options.budget);
  }
  return detection;
}

function fillDetection(slots: Float64Array, detection: Detection): void {
  if (detection.decodeDepth !== undefined) {
    slots[0] = detection.decodeDepth;
  }
  if (detection.base64Mode !== undefined) {
    slots[1] = detection.base64Mode;
  }
  if (detection.redaction !== undefined) {
    slots[2] = detection.redaction;
  }
  if (detection.allowComments !== undefined) {
    slots[3] = detection.allowComments ? 1 : 0;
  }
  if (detection.budget !== undefined) {
    BUDGET_FIELDS.forEach((name, index) => {
      const limit = detection.budget?.[name];
      if (limit !== undefined) {
        slots[4 + index] = limit;
      }
    });
  }
}

function isEmpty(detection: Detection): boolean {
  return (
    detection.decodeDepth === undefined &&
    detection.base64Mode === undefined &&
    detection.redaction === undefined &&
    detection.allowComments === undefined &&
    (detection.budget === undefined || Object.keys(detection.budget).length === 0)
  );
}

let poolSize: number | undefined;

/**
 * The size of Node's thread pool, as libuv reads UV_THREADPOOL_SIZE when
 * the pool starts: 4 when unset, the leading decimal number otherwise, 0
 * as 1, and at most 1,024. Read once, at the first engine: the first engine
 * build starts the pool if nothing did before, and its size is fixed then.
 *
 * @internal
 */
export function threadPoolSize(): number {
  if (poolSize === undefined) {
    poolSize = parsePoolSize(process.env.UV_THREADPOOL_SIZE, process.versions.uv);
  }
  return poolSize;
}

/**
 * libuv's reading of UV_THREADPOOL_SIZE: C atoi into an unsigned int, 0 as
 * 1 and at most 1,024. From libuv 1.52, libuv reads the value into a
 * 16-byte buffer that holds the NUL too, so a value of 16 or more bytes
 * does not fit and the pool keeps its default of 4. A number above
 * 2147483647 overflows atoi, whose result then depends on the platform, so
 * it gives 1, the smallest pool.
 *
 * `value` is the variable as Node decoded it. Node replaces invalid UTF-8
 * with U+FFFD, three bytes in UTF-8 for one to three bytes of the
 * variable, so a value with U+FFFD can have fewer bytes than its UTF-8
 * length. When it may or may not fit the buffer, the result is the smaller
 * of the two sizes, never more than libuv gives.
 *
 * @internal
 */
export function parsePoolSize(value: string | undefined, uv: string): number {
  if (value === undefined) {
    return 4;
  }
  const size = atoiPoolSize(value);
  const [major = 0, minor = 0] = uv.split(".").map(Number);
  if (!(major > 1 || (major === 1 && minor >= 52))) {
    return size;
  }
  const most = Buffer.byteLength(value, "utf8");
  const fewest = most - 2 * (value.match(/\uFFFD/g)?.length ?? 0);
  if (fewest >= 16) {
    return 4;
  }
  return most >= 16 ? Math.min(size, 4) : size;
}

/** The pool size that libuv takes from a value that fits its buffer. */
function atoiPoolSize(value: string): number {
  const match = /^[\t\n\v\f\r ]*([+-]?)(\d*)/.exec(value);
  // Leading zeros do not change the value, so drop them before taking the
  // first 11 digits, enough to tell an overflow.
  const digits = (match?.[2] ?? "").replace(/^0+/, "");
  const number = digits === "" ? 0 : Number(digits.slice(0, 11));
  const negative = match?.[1] === "-";
  if (number > (negative ? 2147483648 : 2147483647)) {
    return 1;
  }
  if (number === 0) {
    return 1;
  }
  // A negative int read as an unsigned int is above the maximum.
  return negative ? 1024 : Math.min(number, 1024);
}

/** The engine options, checked, with the values that the addon takes. @internal */
export interface EngineRequest {
  readonly config: string | Uint8Array<ArrayBuffer> | undefined;
  readonly rules: string[] | undefined;
  readonly ignoreFiles: (string | Uint8Array<ArrayBuffer>)[] | undefined;
  readonly baseline: string | Uint8Array<ArrayBuffer> | undefined;
  readonly slots: Float64Array;
  readonly workers: number;
  readonly maxQueuedBytes: number;
}

/** A text or bytes option, checked, with bytes copied. */
function readTextOrBytes(name: string, value: unknown): string | Uint8Array<ArrayBuffer> {
  if (typeof value === "string") {
    checkText(name, value);
    return value;
  }
  if (types.isUint8Array(value)) {
    checkBytes(name, value);
    return copyBytes(value);
  }
  throw new TypeError(`${name} must be a string or a Uint8Array, not ${describe(value)}`);
}

/** Reads and checks the options of createEngine. @internal */
export function readEngineOptions(value: unknown): EngineRequest {
  const options = readOptions("options", value, ENGINE_KEYS);
  const config = options.config === undefined ? undefined : readTextOrBytes("config", options.config);
  let ignoreFiles: (string | Uint8Array<ArrayBuffer>)[] | undefined;
  if (options.ignoreFiles !== undefined) {
    const list = options.ignoreFiles;
    if (!Array.isArray(list)) {
      throw new TypeError(`ignoreFiles must be an array of strings and Uint8Arrays, not ${describe(list)}`);
    }
    const length = (list as unknown[]).length;
    ignoreFiles = [];
    for (let index = 0; index < length; index += 1) {
      ignoreFiles.push(readTextOrBytes(`ignoreFiles[${index}]`, (list as unknown[])[index]));
    }
  }
  const baseline = options.baseline === undefined ? undefined : readTextOrBytes("baseline", options.baseline);
  let rules: string[] | undefined;
  if (options.rules !== undefined) {
    const list = options.rules;
    if (!Array.isArray(list)) {
      throw new TypeError(`rules must be an array of strings, not ${describe(list)}`);
    }
    const length = (list as unknown[]).length;
    rules = [];
    for (let index = 0; index < length; index += 1) {
      const id: unknown = (list as unknown[])[index];
      if (typeof id !== "string") {
        throw new TypeError(`rules[${index}] must be a string, not ${describe(id)}`);
      }
      checkText(`rules[${index}]`, id);
      rules.push(id);
    }
    if (rules.length === 0) {
      throw new RangeError("rules must name at least one rule; leave it out for every rule");
    }
  }
  const detection = readDetection(options);
  const pool = threadPoolSize();
  let workers: number;
  if (options.workers !== undefined) {
    const maximum = Math.min(pool, MAX_WORKERS);
    workers = checkWhole("workers", options.workers, 1, MAX_WORKERS);
    if (workers > maximum) {
      throw new RangeError(
        `workers is ${workers}, more than ${maximum}, the size of Node's thread pool; set UV_THREADPOOL_SIZE before the pool starts to raise it`,
      );
    }
  } else {
    workers = Math.max(1, Math.min(os.availableParallelism(), pool, 12));
  }
  const slots = new Float64Array(ENGINE_SLOTS).fill(Number.NaN);
  fillDetection(slots, detection);
  slots[10] = workers;
  if (options.maxInputBytes !== undefined) {
    slots[11] = checkLimit("maxInputBytes", options.maxInputBytes);
  }
  if (options.maxResultBytes !== undefined) {
    const limit = checkLimit("maxResultBytes", options.maxResultBytes);
    if (limit < MIN_RESULT_BYTES) {
      throw new RangeError(
        `maxResultBytes must be at least ${MIN_RESULT_BYTES}, the size of the result header, not ${limit}`,
      );
    }
    slots[12] = limit;
  }
  const maxQueuedBytes = options.maxQueuedBytes === undefined ? DEFAULT_QUEUED_BYTES : checkLimit("maxQueuedBytes", options.maxQueuedBytes);
  return { config, rules, ignoreFiles, baseline, slots, workers, maxQueuedBytes };
}

/** The scan options, checked, with the values that the addon takes. @internal */
export interface ScanRequest {
  /** The path for the addon: undefined, a string or a copy of the bytes. */
  readonly path: string | Uint8Array<ArrayBuffer> | undefined;
  readonly overrides: Float64Array | undefined;
  readonly signal: AbortSignal | undefined;
  readonly timeoutMs: number | undefined;
}

/** Reads and checks the options of a scan. @internal */
export function readScanOptions(value: unknown): ScanRequest {
  const options = readOptions("options", value, SCAN_KEYS);
  let path: string | Uint8Array<ArrayBuffer> | undefined;
  if (options.path !== undefined) {
    if (typeof options.path === "string") {
      checkText("path", options.path);
      const length = Buffer.byteLength(options.path, "utf8");
      if (length > MAX_PATH_BYTES) {
        throw new RangeError(`the path is ${length} bytes, more than the limit of ${MAX_PATH_BYTES} bytes`);
      }
      path = options.path === "" ? undefined : options.path;
    } else if (types.isUint8Array(options.path)) {
      const length = checkBytes("path", options.path);
      if (length > MAX_PATH_BYTES) {
        throw new RangeError(`the path is ${length} bytes, more than the limit of ${MAX_PATH_BYTES} bytes`);
      }
      path = length === 0 ? undefined : copyBytes(options.path);
    } else {
      throw new TypeError(`path must be a string or a Uint8Array, not ${describe(options.path)}`);
    }
  }
  let signal: AbortSignal | undefined;
  if (options.signal !== undefined) {
    if (!(options.signal instanceof AbortSignal)) {
      throw new TypeError(`signal must be an AbortSignal, not ${describe(options.signal)}`);
    }
    signal = options.signal;
  }
  let timeoutMs: number | undefined;
  if (options.timeoutMs !== undefined) {
    timeoutMs = checkWhole("timeoutMs", options.timeoutMs, 1, MAX_TIMEOUT_MS);
  }
  const detection = readDetection(options);
  let overrides: Float64Array | undefined;
  if (!isEmpty(detection)) {
    overrides = new Float64Array(DETECTION_SLOTS).fill(Number.NaN);
    fillDetection(overrides, detection);
  }
  return { path, overrides, signal, timeoutMs };
}
