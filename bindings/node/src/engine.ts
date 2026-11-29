// The engine: createEngine, scans, the wait for a worker and close.
//
// The addon runs each build and scan on Node's thread pool and settles a
// Promise on the JavaScript thread. This file limits the scans of one
// engine to its worker count, keeps the others in order, applies the
// signal and the timeout to waiting and running scans, and builds every
// value and error that users see.

import { addAbortListener } from "node:events";
import { inspect } from "node:util";
import { markAsUncloneable } from "node:worker_threads";

import {
  BusyError,
  ClosedError,
  ConfigError,
  InputTooLargeError,
  LibraryError,
  ScanCancelledError,
  ScanTimeoutError,
} from "./errors";
import { type Addon, type CancelHandle, type EngineHandle, type InputHandle, loadAddon, type NativeFailure, unsupportedNode } from "./loader";
import { checkBytes, checkText, describe, readEngineOptions, readScanOptions, type ScanRequest } from "./options";
import { readResult, ZERO_USAGE } from "./result";
import type { Engine, EngineOptions, Rule, ScanOptions, ScanResult } from "./types";

// C ABI statuses that the addon reports.
const STATUS_INVALID_ARGUMENT = 1;
const STATUS_CONFIG = 3;
const STATUS_RULE_SELECTION = 4;
const STATUS_INPUT_TOO_LARGE = 6;
const STATUS_CLOSED = 7;
const STATUS_PANIC = 8;

function isNativeFailure(value: unknown): value is NativeFailure {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as NativeFailure).status === "number" &&
    typeof (value as NativeFailure).message === "string"
  );
}

/** The error for a failure of the addon, which has no input size. */
function nativeError(failure: unknown): Error {
  if (!isNativeFailure(failure)) {
    if (failure instanceof Error) {
      // A JavaScript error, such as a stack overflow in a callback.
      return new LibraryError(`the addon failed: ${failure.message}`, { kind: "engine", cause: failure });
    }
    return new LibraryError("the addon failed while Node was shutting down", { kind: "engine" });
  }
  switch (failure.status) {
    case STATUS_CONFIG:
      return new ConfigError(failure.message, { kind: "config" });
    case STATUS_RULE_SELECTION:
      return new ConfigError(failure.message, { kind: "ruleSelection" });
    case STATUS_CLOSED:
      return new ClosedError("the engine is closed");
    case STATUS_PANIC:
      return new LibraryError(failure.message, { kind: "panic" });
    case STATUS_INVALID_ARGUMENT:
      return new LibraryError(`the addon rejected an argument that this package checked: ${failure.message}`, { kind: "engine" });
    default:
      return new LibraryError(failure.message, { kind: "engine" });
  }
}

const closedError = () => new ClosedError("the engine is closed");

/** One scan, from the call until it settles. */
interface Job {
  /** The text, or the copy of the bytes while the scan waits. */
  input: string | InputHandle | undefined;
  /** The bytes this scan counts against maxQueuedBytes while it waits. */
  readonly queuedBytes: number;
  /** The UTF-8 length of the input. */
  readonly size: number;
  readonly request: ScanRequest;
  /** The deadline, in performance.now() milliseconds. */
  readonly deadline: number | undefined;
  readonly resolve: (result: ScanResult) => void;
  readonly reject: (error: unknown) => void;
  timer: NodeJS.Timeout | undefined;
  cancel: CancelHandle | undefined;
  /** The abort listener, which other listeners cannot stop. */
  onAbort: Disposable | undefined;
  state: "waiting" | "running" | "settled";
}

let warnedUnclosed = false;

// A fallback for engines that are collected without close(): free the
// native engine at once, and warn once per package instance. The native handle also
// frees the engine when it is collected, so the warning is the main effect.
const unclosed = new FinalizationRegistry<{ addon: Addon; handle: EngineHandle }>((held) => {
  try {
    held.addon.engineClose(held.handle).catch(() => undefined);
  } catch {
    // The addon can throw while Node shuts down. The native handle frees
    // the engine when it is collected.
  }
  if (!warnedUnclosed) {
    warnedUnclosed = true;
    process.emitWarning("a rustleaks engine was garbage collected without close(); call close() or use await using when you are done with it", {
      code: "RUSTLEAKS_ENGINE_NOT_CLOSED",
    });
  }
});

/** The class behind the Engine interface. Users get instances from createEngine only. */
class RustleaksEngine implements Engine {
  /** Whether a value is an engine that the constructor built, not a look-alike such as Object.create(prototype). */
  static #is(value: unknown): value is RustleaksEngine {
    return typeof value === "object" && value !== null && #handle in value;
  }

  readonly #addon: Addon;
  readonly #handle: EngineHandle;
  readonly #workers: number;
  readonly #maxInputBytes: number;
  readonly #maxResultBytes: number;
  readonly #maxQueuedBytes: number;
  readonly #rules: readonly Rule[];
  readonly #token = {};
  // Insertion order is the order of the calls.
  readonly #waiting = new Set<Job>();
  #queuedBytes = 0;
  #running = 0;
  #closed = false;
  #closing: Promise<void> | undefined;
  #idle: (() => void) | undefined;

  constructor(addon: Addon, handle: EngineHandle, workers: number, maxQueuedBytes: number) {
    const info = addon.engineInfo(handle);
    this.#addon = addon;
    this.#handle = handle;
    this.#workers = workers;
    this.#maxInputBytes = info.maxInputBytes;
    this.#maxResultBytes = info.maxResultBytes;
    this.#maxQueuedBytes = maxQueuedBytes;
    this.#rules = Object.freeze(
      info.rules.map((rule) =>
        Object.freeze({
          id: rule.id,
          description: rule.description,
          tags: Object.freeze(rule.tags.slice()),
          keywords: Object.freeze(rule.keywords.slice()),
        }),
      ),
    );
    unclosed.register(this, { addon, handle }, this.#token);
    markAsUncloneable(this);
  }

  get workers(): number {
    return this.#workers;
  }

  get maxInputBytes(): number {
    return this.#maxInputBytes;
  }

  get closed(): boolean {
    return this.#closed;
  }

  get rules(): readonly Rule[] {
    return this.#rules;
  }

  scanText(input: string, options?: ScanOptions): Promise<ScanResult> {
    try {
      if (!RustleaksEngine.#is(this)) {
        throw new TypeError("scanText must be called on an engine");
      }
      if (typeof input !== "string") {
        throw new TypeError(`scanText takes a string, not ${describe(input)}; use scanBytes for bytes`);
      }
      checkText("input", input);
      const request = readScanOptions(options);
      const size = Buffer.byteLength(input, "utf8");
      return this.#submit(input, size, false, request);
    } catch (error) {
      return Promise.reject(error);
    }
  }

  scanBytes(input: Uint8Array, options?: ScanOptions): Promise<ScanResult> {
    try {
      if (!RustleaksEngine.#is(this)) {
        throw new TypeError("scanBytes must be called on an engine");
      }
      if (typeof input === "string") {
        throw new TypeError("scanBytes takes a Uint8Array, not a string; use scanText for text");
      }
      checkBytes("input", input);
      const request = readScanOptions(options);
      // An option getter can detach the buffer, so check it again after the
      // options and take the size from this check.
      const size = checkBytes("input", input);
      return this.#submit(input, size, true, request);
    } catch (error) {
      return Promise.reject(error);
    }
  }

  close(): Promise<void> {
    if (!RustleaksEngine.#is(this)) {
      return Promise.reject(new TypeError("close must be called on an engine"));
    }
    this.#closing ??= this.#close();
    return this.#closing;
  }

  [Symbol.asyncDispose](): Promise<void> {
    if (!RustleaksEngine.#is(this)) {
      return Promise.reject(new TypeError("Symbol.asyncDispose must be called on an engine"));
    }
    this.#closing ??= this.#close();
    return this.#closing;
  }

  // util.inspect and console.log show a summary, not the rule list.
  [inspect.custom](depth: number, options: object, show: typeof inspect): string {
    if (depth < 0) {
      return "[Engine]";
    }
    const summary = { workers: this.#workers, maxInputBytes: this.#maxInputBytes, closed: this.#closed, rules: this.#rules.length };
    return `Engine ${show(summary, { ...options, depth } as Parameters<typeof inspect>[1])}`;
  }

  async #close(): Promise<void> {
    this.#closed = true;
    unclosed.unregister(this.#token);
    for (const job of this.#waiting) {
      this.#settle(job, undefined, closedError());
    }
    // The addon marks its handle closed at once and frees the engine when
    // the running scans, which hold their own reference, have ended.
    let failed: Error | undefined;
    let closed: Promise<void> | undefined;
    try {
      closed = this.#addon.engineClose(this.#handle).then(
        () => undefined,
        (failure: unknown) => {
          failed = nativeError(failure);
        },
      );
    } catch (failure) {
      failed = nativeError(failure);
    }
    if (this.#running > 0) {
      await new Promise<void>((resolve) => {
        this.#idle = resolve;
      });
    }
    await closed;
    if (failed !== undefined) {
      throw failed;
    }
  }

  // Applies the checks that follow the argument checks, in order: size,
  // closed, aborted, then admission. A scan starts at once when a worker
  // is free and waits otherwise.
  #submit(input: string | Uint8Array, size: number, bytes: boolean, request: ScanRequest): Promise<ScanResult> {
    if (size > this.#maxInputBytes) {
      throw new InputTooLargeError(`input is ${size} bytes, more than the limit of ${this.#maxInputBytes} bytes`, {
        size,
        limit: this.#maxInputBytes,
      });
    }
    if (this.#closed) {
      throw closedError();
    }
    const signal = request.signal;
    if (signal?.aborted === true) {
      throw new ScanCancelledError("the scan was cancelled before it started", { usage: ZERO_USAGE, cause: signal.reason });
    }
    const start = this.#running < this.#workers;
    if (!start && bytes && this.#queuedBytes + size > this.#maxQueuedBytes) {
      throw new BusyError(
        `every worker of the engine is busy, and this input of ${size} bytes would take the waiting byte inputs over maxQueuedBytes (${this.#maxQueuedBytes})`,
      );
    }
    const deadline = request.timeoutMs === undefined ? undefined : performance.now() + request.timeoutMs;
    let handle: InputHandle | undefined;
    if (bytes) {
      try {
        handle = this.#addon.inputNew(input as Uint8Array);
      } catch (failure) {
        throw nativeError(failure);
      }
    }
    return new Promise<ScanResult>((resolve, reject) => {
      const job: Job = {
        input: bytes ? handle : (input as string),
        queuedBytes: bytes && !start ? size : 0,
        size,
        request,
        deadline,
        resolve,
        reject,
        timer: undefined,
        cancel: undefined,
        onAbort: undefined,
        state: "waiting",
      };
      if (signal !== undefined) {
        job.onAbort = addAbortListener(signal, () => this.#abort(job));
      }
      if (start) {
        this.#run(job);
        return;
      }
      this.#waiting.add(job);
      this.#queuedBytes += job.queuedBytes;
      if (deadline !== undefined) {
        job.timer = setTimeout(() => this.#settle(job, undefined, this.#timeout(job)), Math.max(0, deadline - performance.now()));
      }
    });
  }

  #timeout(job: Job): ScanTimeoutError {
    return new ScanTimeoutError(`the scan did not start within ${job.request.timeoutMs} ms`, { usage: ZERO_USAGE });
  }

  // The error of a scan whose signal was aborted while it waited, or the
  // value that the signal's reason getter threw.
  #cancelledWaiting(job: Job): unknown {
    try {
      return new ScanCancelledError("the scan was cancelled while it waited for a worker", { usage: ZERO_USAGE, cause: job.request.signal?.reason });
    } catch (error) {
      return error;
    }
  }

  #abort(job: Job): void {
    job.onAbort = undefined;
    if (job.state === "waiting") {
      this.#settle(job, undefined, this.#cancelledWaiting(job));
    } else if (job.state === "running" && job.cancel !== undefined) {
      this.#addon.cancelSet(job.cancel);
    }
  }

  // Removes a job from the wait, frees what it holds and settles it once.
  #settle(job: Job, result: ScanResult | undefined, error?: unknown): void {
    if (job.state === "settled") {
      return;
    }
    if (job.state === "waiting") {
      this.#waiting.delete(job);
      this.#queuedBytes -= job.queuedBytes;
    }
    job.state = "settled";
    if (job.timer !== undefined) {
      clearTimeout(job.timer);
      job.timer = undefined;
    }
    if (job.onAbort !== undefined) {
      job.onAbort[Symbol.dispose]();
      job.onAbort = undefined;
    }
    if (job.input !== undefined && typeof job.input !== "string") {
      this.#addon.inputFree(job.input);
    }
    job.input = undefined;
    if (result !== undefined) {
      job.resolve(result);
    } else {
      job.reject(error);
    }
  }

  // Starts a job on a worker, unless its signal was aborted while it
  // waited. A signal whose aborted or reason getter throws rejects its job
  // with the thrown value, and the other jobs go on.
  #run(job: Job): void {
    if (job.state === "waiting") {
      let cancelled: { readonly error: unknown } | undefined;
      try {
        if (job.request.signal?.aborted === true) {
          cancelled = { error: this.#cancelledWaiting(job) };
        }
      } catch (error) {
        cancelled = { error };
      }
      if (cancelled !== undefined) {
        this.#settle(job, undefined, cancelled.error);
        return;
      }
    }
    if (job.state === "waiting" && this.#waiting.delete(job)) {
      this.#queuedBytes -= job.queuedBytes;
    }
    job.state = "running";
    if (job.timer !== undefined) {
      clearTimeout(job.timer);
      job.timer = undefined;
    }
    let msLeft: number | undefined;
    if (job.deadline !== undefined) {
      msLeft = job.deadline - performance.now();
      if (msLeft <= 0) {
        this.#settle(job, undefined, this.#timeout(job));
        return;
      }
    }
    const signal = job.request.signal;
    let scan: Promise<ArrayBuffer>;
    try {
      if (signal !== undefined) {
        job.cancel = this.#addon.cancelNew();
      }
      scan = this.#addon.scan(this.#handle, job.input as string | InputHandle, job.request.path, job.request.overrides, job.cancel, msLeft);
    } catch (failure) {
      this.#settle(job, undefined, this.#scanError(failure, job));
      return;
    }
    // The addon took the input. A string is not needed any more either.
    job.input = undefined;
    this.#running += 1;
    scan.then(
      (buffer) => {
        let result: ScanResult;
        try {
          result = readResult(buffer, {
            path: job.request.path,
            reason: () => signal?.reason,
            timeoutMs: job.request.timeoutMs,
            maxResultBytes: this.#maxResultBytes,
          });
        } catch (error) {
          this.#finish(job, undefined, error);
          return;
        }
        this.#finish(job, result);
      },
      (failure: unknown) => this.#finish(job, undefined, this.#scanError(failure, job)),
    );
  }

  #scanError(failure: unknown, job: Job): Error {
    if (isNativeFailure(failure) && failure.status === STATUS_INPUT_TOO_LARGE) {
      return new InputTooLargeError(`input is ${job.size} bytes, more than the limit of ${this.#maxInputBytes} bytes`, {
        size: job.size,
        limit: this.#maxInputBytes,
      });
    }
    return nativeError(failure);
  }

  // Ends a running job and starts the next waiting ones.
  #finish(job: Job, result: ScanResult | undefined, error?: unknown): void {
    this.#running -= 1;
    this.#settle(job, result, error);
    this.#pump();
    if (this.#running === 0 && this.#idle !== undefined) {
      const idle = this.#idle;
      this.#idle = undefined;
      idle();
    }
  }

  #pump(): void {
    while (this.#running < this.#workers && !this.#closed) {
      const next = this.#waiting.values().next();
      if (next.done === true) {
        return;
      }
      this.#run(next.value);
    }
  }
}
Object.defineProperty(RustleaksEngine.prototype, Symbol.toStringTag, { value: "Engine" });

/**
 * Builds an engine. Building prepares rule matchers and indexes, so build one engine and
 * reuse it. The build runs on Node's thread pool. The first call loads the
 * native addon; importing the package never does.
 *
 * Rejects, and never throws, with: `TypeError` or `RangeError` for a bad
 * option; {@link TextEncodingError} for a `config` or rule ID with a lone
 * surrogate; {@link ConfigError} for a configuration that does not load or
 * an unknown rule ID; {@link LibraryError} when the addon cannot be loaded
 * or fails, and with `kind` `"unsupportedPlatform"` on a Node older than 24.
 *
 * @param options See {@link EngineOptions}. Default: every built-in rule
 *   and the defaults of each option.
 */
export function createEngine(options?: EngineOptions): Promise<Engine> {
  try {
    const oldNode = unsupportedNode(process.versions.node);
    if (oldNode !== undefined) {
      throw oldNode;
    }
    const request = readEngineOptions(options);
    const addon = loadAddon();
    let build: Promise<EngineHandle>;
    try {
      build = addon.engineNew(request.config, request.rules, request.slots);
    } catch (failure) {
      throw nativeError(failure);
    }
    return build.then(
      (handle) => {
        try {
          return new RustleaksEngine(addon, handle, request.workers, request.maxQueuedBytes);
        } catch (failure) {
          addon.engineClose(handle).catch(() => undefined);
          throw nativeError(failure);
        }
      },
      (failure: unknown) => {
        throw nativeError(failure);
      },
    );
  } catch (error) {
    return Promise.reject(error);
  }
}
