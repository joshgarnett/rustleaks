// The error classes of the package. No error holds scanned input, findings
// or text given to scanText. A ConfigError message can quote configuration
// text.

import type { BudgetName, Usage } from "./types";

// The brand that isRustleaksError reads. Symbol.for gives the same symbol to
// every copy of the package in a process, so the check works across copies.
const BRAND = Symbol.for("rustleaks.error");

/**
 * The kind of a {@link ConfigError}: `"config"` for a configuration that
 * does not load, `"ruleSelection"` for a rule ID that the configuration
 * does not have or more than 4,096 rule IDs.
 */
export type ConfigErrorKind = "config" | "ruleSelection";

/**
 * The kind of a {@link LibraryError}:
 *
 * - `"packageMissing"`: the platform package for this system is not
 *   installed.
 * - `"unsupportedPlatform"`: no platform package exists for this system.
 * - `"load"`: the addon cannot be loaded, or is not a Rustleaks addon.
 * - `"version"`: the addon has another version than the package.
 * - `"engine"`: the addon failed for a reason outside the configuration,
 *   such as an allocation that failed.
 * - `"panic"`: the addon caught an internal error. The engine stays usable.
 */
export type LibraryErrorKind = "load" | "version" | "engine" | "panic" | "packageMissing" | "unsupportedPlatform";

/**
 * Why an {@link IncompleteScanError} stopped: `"cancelled"`, `"timeout"`,
 * `"budget"`, or `"other"` for a reason that this version does not name.
 */
export type Termination = "cancelled" | "timeout" | "budget" | "other";

/**
 * The base class of every error of the package. Wrong argument types reject
 * with `TypeError` and bad values with `RangeError`; those are not
 * `RustleaksError`. Use {@link isRustleaksError} rather than `instanceof`
 * when two copies of the package can be loaded, as under some test runners.
 */
export class RustleaksError extends Error {
  /** A stable code that starts with `ERR_RUSTLEAKS_`, one per class. */
  readonly code: string;

  /**
   * Builds an error with a message and a code. The package builds every
   * error it rejects with; the constructors are public so that tests can
   * build them too.
   */
  constructor(message: string, code = "ERR_RUSTLEAKS", options?: ErrorOptions) {
    super(message, options);
    this.code = code;
  }
}
Object.defineProperty(RustleaksError.prototype, BRAND, { value: true });

/**
 * Whether a value is an error of this package, from any copy of it loaded
 * in the process.
 */
export function isRustleaksError(value: unknown): value is RustleaksError {
  return value instanceof Error && (value as unknown as Record<symbol, unknown>)[BRAND] === true;
}

/** The details of a {@link ConfigError}. */
export interface ConfigErrorDetails {
  /** The kind; see {@link ConfigErrorKind}. */
  readonly kind: ConfigErrorKind;
}

/**
 * The configuration does not load, or the rule selection is not valid. The
 * message is the full message of the engine and can quote configuration
 * text.
 */
export class ConfigError extends RustleaksError {
  /** The kind; see {@link ConfigErrorKind}. */
  readonly kind: ConfigErrorKind;

  /** Builds a `ConfigError` with code `ERR_RUSTLEAKS_CONFIG`. */
  constructor(message: string, details: ConfigErrorDetails) {
    super(message, "ERR_RUSTLEAKS_CONFIG");
    this.kind = details.kind;
  }
}

/** The details of an {@link InputTooLargeError}. */
export interface InputTooLargeErrorDetails {
  /** The input length in bytes; for text, its UTF-8 length. */
  readonly size: number;
  /** The engine's `maxInputBytes`. */
  readonly limit: number;
}

/** The input is longer than the engine's `maxInputBytes`. */
export class InputTooLargeError extends RustleaksError {
  /** The input length in bytes; for text, its UTF-8 length. */
  readonly size: number;
  /** The engine's `maxInputBytes`. */
  readonly limit: number;

  /** Builds an `InputTooLargeError` with code `ERR_RUSTLEAKS_INPUT_TOO_LARGE`. */
  constructor(message: string, details: InputTooLargeErrorDetails) {
    super(message, "ERR_RUSTLEAKS_INPUT_TOO_LARGE");
    this.size = details.size;
    this.limit = details.limit;
  }
}

/** The details of a {@link ResultTooLargeError}. */
export interface ResultTooLargeErrorDetails {
  /** The engine's `maxResultBytes`. */
  readonly limit: number;
  /** What the scan used. */
  readonly usage: Usage;
}

/**
 * The scan completed, but its findings need a result buffer larger than
 * the engine's `maxResultBytes`. No findings are returned. Raise the limit,
 * or lower `budget.findingRecords` or `budget.findingPayloadBytes`.
 */
export class ResultTooLargeError extends RustleaksError {
  /** The engine's `maxResultBytes`. */
  readonly limit: number;
  /** What the scan used. */
  readonly usage: Usage;

  /** Builds a `ResultTooLargeError` with code `ERR_RUSTLEAKS_RESULT_TOO_LARGE`. */
  constructor(message: string, details: ResultTooLargeErrorDetails) {
    super(message, "ERR_RUSTLEAKS_RESULT_TOO_LARGE");
    this.limit = details.limit;
    this.usage = details.usage;
  }
}

/**
 * Every worker of the engine is busy, and the byte scans waiting for one
 * would hold more than the engine's `maxQueuedBytes`. Text scans never
 * reject with it.
 */
export class BusyError extends RustleaksError {
  /** Builds a `BusyError` with code `ERR_RUSTLEAKS_BUSY`. */
  constructor(message: string) {
    super(message, "ERR_RUSTLEAKS_BUSY");
  }
}

/** The engine is closed. */
export class ClosedError extends RustleaksError {
  /** Builds a `ClosedError` with code `ERR_RUSTLEAKS_CLOSED`. */
  constructor(message: string) {
    super(message, "ERR_RUSTLEAKS_CLOSED");
  }
}

/** The details of a {@link TextEncodingError}. */
export interface TextEncodingErrorDetails {
  /**
   * The argument or option that holds the text: `"input"`, `"path"`,
   * `"config"` or `"rules[N]"` for the rule ID at index N.
   */
  readonly field: string;
  /** The index of the first lone surrogate, in UTF-16 code units. */
  readonly index: number;
}

/**
 * Text that UTF-8 cannot encode: a string with a lone surrogate given as
 * the input of `scanText`, a `path`, a `config` or a rule ID. Node would
 * replace a lone surrogate with U+FFFD, which would change offsets and
 * could hide a match, so the package rejects it. The error holds the field
 * and the index, never the text.
 */
export class TextEncodingError extends RustleaksError {
  /**
   * The argument or option that holds the text: `"input"`, `"path"`,
   * `"config"` or `"rules[N]"` for the rule ID at index N.
   */
  readonly field: string;
  /** The index of the first lone surrogate, in UTF-16 code units. */
  readonly index: number;

  /** Builds a `TextEncodingError` with code `ERR_RUSTLEAKS_TEXT_ENCODING`. */
  constructor(message: string, details: TextEncodingErrorDetails) {
    super(message, "ERR_RUSTLEAKS_TEXT_ENCODING");
    this.field = details.field;
    this.index = details.index;
  }
}

/** The details of a {@link LibraryError}. */
export interface LibraryErrorDetails {
  /** The kind; see {@link LibraryErrorKind}. */
  readonly kind: LibraryErrorKind;
  /** Node's own error, for a load failure. */
  readonly cause?: unknown;
}

/**
 * The native addon cannot be used, or failed inside. `createEngine` loads
 * the addon, so the `"packageMissing"`, `"unsupportedPlatform"`, `"load"`
 * and `"version"` kinds come from it; importing the package never fails.
 * The message says what to do. See the troubleshooting table of the guide.
 */
export class LibraryError extends RustleaksError {
  /** The kind; see {@link LibraryErrorKind}. */
  readonly kind: LibraryErrorKind;

  /** Builds a `LibraryError` with code `ERR_RUSTLEAKS_LIBRARY`. */
  constructor(message: string, details: LibraryErrorDetails) {
    super(message, "ERR_RUSTLEAKS_LIBRARY", "cause" in details ? { cause: details.cause } : undefined);
    this.kind = details.kind;
  }
}

/** The details of an {@link IncompleteScanError}. */
export interface IncompleteScanErrorDetails {
  /** What the scan used before it stopped. */
  readonly usage: Usage;
  /** For a cancelled scan, the reason of its signal. */
  readonly cause?: unknown;
}

/**
 * The scan stopped before it read the whole input, so it has no result:
 * no findings are returned, because they would not be complete. The
 * subclasses say why. A scan never returns part of its findings.
 */
export class IncompleteScanError extends RustleaksError {
  /** Why the scan stopped; see {@link Termination}. */
  readonly termination: Termination;
  /** What the scan used before it stopped. All 0 for a scan that never started. */
  readonly usage: Usage;

  /**
   * Builds an `IncompleteScanError` with code `ERR_RUSTLEAKS_INCOMPLETE`
   * and termination `"other"`.
   */
  constructor(message: string, details: IncompleteScanErrorDetails, code = "ERR_RUSTLEAKS_INCOMPLETE", termination: Termination = "other") {
    super(message, code, "cause" in details ? { cause: details.cause } : undefined);
    this.termination = termination;
    this.usage = details.usage;
  }
}

/**
 * The scan's signal was aborted. `name` is `"AbortError"`, as for other
 * Node APIs, and `cause` is `signal.reason`.
 */
export class ScanCancelledError extends IncompleteScanError {
  /** Builds a `ScanCancelledError` with code `ERR_RUSTLEAKS_CANCELLED`. */
  constructor(message: string, details: IncompleteScanErrorDetails) {
    super(message, details, "ERR_RUSTLEAKS_CANCELLED", "cancelled");
  }
}

/**
 * The scan's `timeoutMs` passed, while it waited or while it ran. `name` is
 * `"TimeoutError"`.
 */
export class ScanTimeoutError extends IncompleteScanError {
  /** Builds a `ScanTimeoutError` with code `ERR_RUSTLEAKS_TIMEOUT`. */
  constructor(message: string, details: IncompleteScanErrorDetails) {
    super(message, details, "ERR_RUSTLEAKS_TIMEOUT", "timeout");
  }
}

/** The details of a {@link BudgetExceededError}. */
export interface BudgetExceededErrorDetails extends IncompleteScanErrorDetails {
  /** The budget that ran out. */
  readonly budget: BudgetName;
  /** Its limit, inclusive. */
  readonly limit: number;
  /** The amount used before the step that did not fit. */
  readonly consumed: number;
  /** The amount that step asked for. */
  readonly requested: number;
}

/** A {@link Budget} ran out. */
export class BudgetExceededError extends IncompleteScanError {
  /** The budget that ran out. */
  readonly budget: BudgetName;
  /** Its limit, inclusive. */
  readonly limit: number;
  /** The amount used before the step that did not fit. */
  readonly consumed: number;
  /** The amount that step asked for. */
  readonly requested: number;

  /** Builds a `BudgetExceededError` with code `ERR_RUSTLEAKS_BUDGET`. */
  constructor(message: string, details: BudgetExceededErrorDetails) {
    super(message, details, "ERR_RUSTLEAKS_BUDGET", "budget");
    this.budget = details.budget;
    this.limit = details.limit;
    this.consumed = details.consumed;
    this.requested = details.requested;
  }
}

// Each class names itself, on the prototype so that the name is not an own
// property of each error. A cancelled scan and a timeout use the names that
// Node gives these errors.
for (const [constructor, name] of [
  [RustleaksError, "RustleaksError"],
  [ConfigError, "ConfigError"],
  [InputTooLargeError, "InputTooLargeError"],
  [ResultTooLargeError, "ResultTooLargeError"],
  [BusyError, "BusyError"],
  [ClosedError, "ClosedError"],
  [TextEncodingError, "TextEncodingError"],
  [LibraryError, "LibraryError"],
  [IncompleteScanError, "IncompleteScanError"],
  [ScanCancelledError, "AbortError"],
  [ScanTimeoutError, "TimeoutError"],
  [BudgetExceededError, "BudgetExceededError"],
] as const) {
  Object.defineProperty(constructor.prototype, "name", { configurable: true, value: name, writable: true });
}
