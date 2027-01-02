// Reads the result buffer that the addon's scan resolves with, and builds
// the findings. The layout is in crates/rustleaks-ffi/src/node/pack.rs:
// doubles in the machine's byte order, as a Float64Array reads them, for
// the header, string table, records, tags and required records, then a
// byte region with the strings, secrets, matches and lines.

import { inspect } from "node:util";
import { markAsUncloneable } from "node:worker_threads";

import {
  BudgetExceededError,
  IncompleteScanError,
  LibraryError,
  ResultTooLargeError,
  ScanCancelledError,
  ScanTimeoutError,
} from "./errors";
import { BUDGET_FIELDS, RESULT_HEADER_SLOTS } from "./options";
import type { Finding, FindingJSON, RequiredFinding, RequiredFindingJSON, ScanResult, Usage } from "./types";

/** The version of the result layout that this code reads. @internal */
export const RESULT_FORMAT = 2;

const HEADER = RESULT_HEADER_SLOTS;
const RECORD = 24;
const REQUIRED = 17;
const decoder = new TextDecoder();

/** The usage of a scan that never reached the addon. @internal */
export const ZERO_USAGE: Usage = Object.freeze({
  decodedBytes: 0,
  workUnits: 0,
  findingRecords: 0,
  findingPayloadBytes: 0,
  collectedSpans: 0,
  normalizationBytes: 0,
});

/** Per-result state that findings share: the bytes and decoded lines. */
interface Shared {
  readonly bytes: Uint8Array<ArrayBuffer>;
  readonly lines: Map<number, string>;
}

/** The part of one finding that holds the secret, match and line. */
interface Spans {
  readonly shared: Shared;
  readonly secret: number;
  readonly secretLength: number;
  readonly match: number;
  readonly matchLength: number;
  readonly line: number;
  readonly lineLength: number;
}

function text(shared: Shared, offset: number, length: number): string {
  return decoder.decode(shared.bytes.subarray(offset, offset + length));
}

function lineText(spans: Spans): string {
  // Findings on one long line share its bytes, so decode it once.
  let line = spans.shared.lines.get(spans.line);
  if (line === undefined) {
    line = text(spans.shared, spans.line, spans.lineLength);
    spans.shared.lines.set(spans.line, line);
  }
  return line;
}

function copy(spans: Spans, offset: number, length: number): Uint8Array<ArrayBuffer> {
  return spans.shared.bytes.slice(offset, offset + length);
}

// The fields of RequiredFindingJSON, in the order of toJSON and inspect.
const REQUIRED_FIELDS = [
  "ruleId",
  "startLine",
  "endLine",
  "startColumn",
  "endColumn",
  "lastLine",
  "lastColumn",
  "secretRange",
  "matchRange",
] as const;

/**
 * A required finding, built as a finding is: the fields that hold no
 * secret are own properties, and the bytes are in a private field.
 */
class RustleaksRequiredFinding implements RequiredFinding {
  readonly ruleId: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly startColumn: number;
  readonly endColumn: number;
  readonly lastLine: number;
  readonly lastColumn: number;
  readonly secretRange: readonly [start: number, end: number] | null;
  readonly matchRange: readonly [start: number, end: number] | null;
  readonly #spans: Spans;

  constructor(json: RequiredFindingJSON, spans: Spans) {
    this.ruleId = json.ruleId;
    this.startLine = json.startLine;
    this.endLine = json.endLine;
    this.startColumn = json.startColumn;
    this.endColumn = json.endColumn;
    this.lastLine = json.lastLine;
    this.lastColumn = json.lastColumn;
    this.secretRange = json.secretRange;
    this.matchRange = json.matchRange;
    this.#spans = spans;
    markAsUncloneable(this);
    Object.freeze(this);
  }

  get secret(): string {
    const spans = this.#spans;
    return text(spans.shared, spans.secret, spans.secretLength);
  }

  get match(): string {
    const spans = this.#spans;
    return text(spans.shared, spans.match, spans.matchLength);
  }

  get line(): string {
    return lineText(this.#spans);
  }

  secretBytes(): Uint8Array<ArrayBuffer> {
    const spans = this.#spans;
    return copy(spans, spans.secret, spans.secretLength);
  }

  matchBytes(): Uint8Array<ArrayBuffer> {
    const spans = this.#spans;
    return copy(spans, spans.match, spans.matchLength);
  }

  lineBytes(): Uint8Array<ArrayBuffer> {
    const spans = this.#spans;
    return copy(spans, spans.line, spans.lineLength);
  }

  toJSON(): RequiredFindingJSON {
    const json: Record<string, unknown> = {};
    for (const field of REQUIRED_FIELDS) {
      json[field] = this[field];
    }
    return json as unknown as RequiredFindingJSON;
  }

  // util.inspect and console.log show the fields of toJSON() only.
  [inspect.custom](depth: number, options: object, show: typeof inspect): string {
    if (depth < 0) {
      return "[RequiredFinding]";
    }
    return `RequiredFinding ${show(this.toJSON(), { ...options, depth } as Parameters<typeof inspect>[1])}`;
  }
}
Object.defineProperty(RustleaksRequiredFinding.prototype, Symbol.toStringTag, { value: "RequiredFinding" });

// The fields of FindingJSON, in the order of toJSON and inspect.
const FIELDS = [
  "ruleId",
  "description",
  "tags",
  "path",
  "fingerprint",
  "startLine",
  "endLine",
  "startColumn",
  "endColumn",
  "lastLine",
  "lastColumn",
  "secretRange",
  "matchRange",
  "entropy",
  "required",
] as const;

/**
 * A finding. The fields that hold no secret are own properties; the bytes
 * of the secret, match and line are in a private field, read by getters on
 * the prototype. The class is not exported, so findings are only built here.
 */
class RustleaksFinding implements Finding {
  readonly ruleId: string;
  readonly description: string;
  readonly tags: readonly string[];
  readonly path: string | Uint8Array | undefined;
  readonly fingerprint: string | Uint8Array;
  readonly startLine: number;
  readonly endLine: number;
  readonly startColumn: number;
  readonly endColumn: number;
  readonly lastLine: number;
  readonly lastColumn: number;
  readonly secretRange: readonly [start: number, end: number] | null;
  readonly matchRange: readonly [start: number, end: number] | null;
  readonly entropy: number;
  readonly required: readonly RequiredFinding[];
  readonly #spans: Spans;

  constructor(json: Omit<FindingJSON, "required">, spans: Spans, required: readonly RequiredFinding[]) {
    this.ruleId = json.ruleId;
    this.description = json.description;
    this.tags = json.tags;
    this.path = json.path;
    this.fingerprint = json.fingerprint;
    this.startLine = json.startLine;
    this.endLine = json.endLine;
    this.startColumn = json.startColumn;
    this.endColumn = json.endColumn;
    this.lastLine = json.lastLine;
    this.lastColumn = json.lastColumn;
    this.secretRange = json.secretRange;
    this.matchRange = json.matchRange;
    this.entropy = json.entropy;
    this.required = required;
    this.#spans = spans;
    markAsUncloneable(this);
    Object.freeze(this);
  }

  get secret(): string {
    const spans = this.#spans;
    return text(spans.shared, spans.secret, spans.secretLength);
  }

  get match(): string {
    const spans = this.#spans;
    return text(spans.shared, spans.match, spans.matchLength);
  }

  get line(): string {
    return lineText(this.#spans);
  }

  secretBytes(): Uint8Array<ArrayBuffer> {
    const spans = this.#spans;
    return copy(spans, spans.secret, spans.secretLength);
  }

  matchBytes(): Uint8Array<ArrayBuffer> {
    const spans = this.#spans;
    return copy(spans, spans.match, spans.matchLength);
  }

  lineBytes(): Uint8Array<ArrayBuffer> {
    const spans = this.#spans;
    return copy(spans, spans.line, spans.lineLength);
  }

  toJSON(): FindingJSON {
    const json: Record<string, unknown> = {};
    for (const field of FIELDS) {
      json[field] = field === "required" ? Object.freeze(this.required.map((required) => required.toJSON())) : this[field];
    }
    return json as unknown as FindingJSON;
  }

  // util.inspect and console.log show the fields of toJSON() only.
  [inspect.custom](depth: number, options: object, show: typeof inspect): string {
    if (depth < 0) {
      return "[Finding]";
    }
    return `Finding ${show(this.toJSON(), { ...options, depth } as Parameters<typeof inspect>[1])}`;
  }
}
Object.defineProperty(RustleaksFinding.prototype, Symbol.toStringTag, { value: "Finding" });

/** The values that a result needs besides the buffer. @internal */
export interface ReadContext {
  /** The path that findings report. */
  readonly path: string | Uint8Array | undefined;
  /** The reason of the scan's signal, for a cancelled scan. */
  readonly reason: () => unknown;
  /** The scan's timeout, for the message of a timeout. */
  readonly timeoutMs: number | undefined;
  /** The engine's maxResultBytes. */
  readonly maxResultBytes: number;
}

function malformed(detail: string): LibraryError {
  return new LibraryError(`the addon returned a result that this package cannot read: ${detail}`, { kind: "engine" });
}

function readUsage(header: Float64Array): Usage {
  return Object.freeze({
    decodedBytes: header[6] as number,
    workUnits: header[7] as number,
    findingRecords: header[8] as number,
    findingPayloadBytes: header[9] as number,
    collectedSpans: header[10] as number,
    normalizationBytes: header[11] as number,
  });
}

function range(slots: Float64Array, at: number): readonly [number, number] | null {
  const start = slots[at] as number;
  if (start < 0) {
    return null;
  }
  return Object.freeze([start, slots[at + 1] as number] as const);
}

/**
 * Reads a result buffer. Returns the result of a complete scan, or throws
 * the error of an incomplete one.
 *
 * @internal
 */
export function readResult(buffer: unknown, context: ReadContext): ScanResult {
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < HEADER * 8) {
    throw malformed("not an ArrayBuffer with a header");
  }
  const header = new Float64Array(buffer, 0, HEADER);
  if (header[0] !== RESULT_FORMAT) {
    throw malformed(`format ${header[0]}, expected ${RESULT_FORMAT}`);
  }
  const usage = readUsage(header);
  const termination = header[1];
  switch (termination) {
    case 0:
      break;
    case 1:
      throw new ScanCancelledError("the scan was cancelled", { usage, cause: context.reason() });
    case 2:
      throw new ScanTimeoutError(`the scan did not finish within ${context.timeoutMs} ms`, { usage });
    case 3: {
      const budget = BUDGET_FIELDS[(header[2] as number) - 1];
      if (budget === undefined) {
        throw malformed(`budget ${header[2]}`);
      }
      const limit = header[3] as number;
      const consumed = header[4] as number;
      const requested = header[5] as number;
      throw new BudgetExceededError(
        `the scan stopped because its ${budget} budget of ${limit} ran out: it had used ${consumed} and asked for ${requested} more`,
        { usage, budget, limit, consumed, requested },
      );
    }
    case 5:
      throw new ResultTooLargeError(
        `the findings need a result of ${header[17]} bytes, more than the engine's maxResultBytes of ${context.maxResultBytes}`,
        { limit: context.maxResultBytes, usage },
      );
    default:
      throw new IncompleteScanError("the scan stopped before it read the whole input", { usage });
  }
  const count = header[12] as number;
  const strings = header[13] as number;
  const tagSlots = header[14] as number;
  const bytesOffset = header[15] as number;
  const bytesLength = header[16] as number;
  const requiredCount = header[18] as number;
  if (
    bytesOffset !== 8 * (HEADER + 2 * strings + RECORD * count + tagSlots + REQUIRED * requiredCount) ||
    bytesOffset + bytesLength !== buffer.byteLength
  ) {
    throw malformed("the sizes in the header do not add up");
  }
  const slots = new Float64Array(buffer, 0, bytesOffset / 8);
  const shared: Shared = { bytes: new Uint8Array(buffer, bytesOffset, bytesLength), lines: new Map() };
  const table: string[] = [];
  for (let index = 0; index < strings; index += 1) {
    table.push(text(shared, slots[HEADER + 2 * index] as number, slots[HEADER + 2 * index + 1] as number));
  }
  // A fingerprint holds the path, so for a byte path it is bytes too: the
  // exact bytes of its string, which need not be UTF-8.
  const bytePath = context.path instanceof Uint8Array;
  const fingerprint = (index: number): string | Uint8Array => {
    if (!bytePath) {
      return table[index] as string;
    }
    const offset = slots[HEADER + 2 * index] as number;
    return shared.bytes.slice(offset, offset + (slots[HEADER + 2 * index + 1] as number));
  };
  // Each finding has its own tag slots, but findings of one rule name the
  // same tag strings. Keyed on those string indices, each distinct tag
  // list is built and frozen once per result.
  const tagLists = new Map<string, readonly string[]>();
  const records = HEADER + 2 * strings;
  const tags = records + RECORD * count;
  const requiredRecords = tags + tagSlots;
  const noRequired: readonly RequiredFinding[] = Object.freeze([]);
  const findings: Finding[] = [];
  for (let index = 0; index < count; index += 1) {
    const at = records + RECORD * index;
    const tagOffset = slots[at + 2] as number;
    const tagCount = slots[at + 3] as number;
    if (!(tagOffset >= 0 && tagCount >= 0 && tagOffset + tagCount <= tagSlots)) {
      throw malformed(`finding ${index} has tags outside the tag slots`);
    }
    const tagStart = tags + tagOffset;
    const indices = slots.subarray(tagStart, tagStart + tagCount);
    const key = indices.join(",");
    let tagList = tagLists.get(key);
    if (tagList === undefined) {
      const list: string[] = [];
      for (const stringIndex of indices) {
        list.push(table[stringIndex] as string);
      }
      tagList = Object.freeze(list);
      tagLists.set(key, tagList);
    }
    const requiredStart = slots[at + 19] as number;
    const requiredLength = slots[at + 20] as number;
    if (!(requiredStart >= 0 && requiredLength >= 0 && requiredStart + requiredLength <= requiredCount)) {
      throw malformed(`finding ${index} has required findings outside the required records`);
    }
    let required = noRequired;
    if (requiredLength > 0) {
      const list: RequiredFinding[] = [];
      for (let slot = requiredStart; slot < requiredStart + requiredLength; slot += 1) {
        const q = requiredRecords + REQUIRED * slot;
        list.push(
          new RustleaksRequiredFinding(
            {
              ruleId: table[slots[q] as number] as string,
              startLine: slots[q + 7] as number,
              endLine: slots[q + 8] as number,
              startColumn: slots[q + 9] as number,
              endColumn: slots[q + 10] as number,
              lastLine: slots[q + 15] as number,
              lastColumn: slots[q + 16] as number,
              secretRange: range(slots, q + 11),
              matchRange: range(slots, q + 13),
            },
            {
              shared,
              secret: slots[q + 1] as number,
              secretLength: slots[q + 2] as number,
              match: slots[q + 3] as number,
              matchLength: slots[q + 4] as number,
              line: slots[q + 5] as number,
              lineLength: slots[q + 6] as number,
            },
          ),
        );
      }
      markAsUncloneable(list);
      required = Object.freeze(list);
    }
    findings.push(
      new RustleaksFinding(
        {
          ruleId: table[slots[at] as number] as string,
          description: table[slots[at + 1] as number] as string,
          tags: tagList,
          path: context.path,
          fingerprint: fingerprint(slots[at + 21] as number),
          startLine: slots[at + 10] as number,
          endLine: slots[at + 11] as number,
          startColumn: slots[at + 12] as number,
          endColumn: slots[at + 13] as number,
          lastLine: slots[at + 22] as number,
          lastColumn: slots[at + 23] as number,
          secretRange: range(slots, at + 14),
          matchRange: range(slots, at + 16),
          entropy: slots[at + 18] as number,
        },
        {
          shared,
          secret: slots[at + 4] as number,
          secretLength: slots[at + 5] as number,
          match: slots[at + 6] as number,
          matchLength: slots[at + 7] as number,
          line: slots[at + 8] as number,
          lineLength: slots[at + 9] as number,
        },
        required,
      ),
    );
  }
  return makeResult(findings, usage);
}

/** A result object, marked so that it cannot be cloned. @internal */
export function makeResult(findings: Finding[], usage: Usage): ScanResult {
  markAsUncloneable(findings);
  Object.freeze(findings);
  const result = { findings, usage } as ScanResult;
  markAsUncloneable(result);
  return Object.freeze(result);
}
