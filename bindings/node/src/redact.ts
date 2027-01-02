// The redaction helper: masks the secrets of findings in scanned text. It
// runs in JavaScript and needs no addon.

import { types } from "node:util";

import { checkBytes, checkText, checkWhole, describe } from "./options";
import type { FindingJSON, RequiredFindingJSON } from "./types";

/** The fields of a required finding that redactText reads. */
type RequiredPosition = Pick<RequiredFindingJSON, "secretRange" | "startLine" | "endLine" | "startColumn" | "endColumn">;

/** The fields of a finding that redactText reads. */
type Position = Pick<FindingJSON, "secretRange" | "startLine" | "endLine" | "startColumn" | "endColumn"> & {
  readonly required?: readonly RequiredPosition[] | undefined;
};

const encoder = new TextEncoder();
// ignoreBOM keeps a byte order mark at the start of the text.
const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
const REDACTED = encoder.encode("REDACTED");
const ELLIPSIS = encoder.encode("...");

/**
 * Returns a copy of `text` with the secret of each finding masked, for text
 * that you log or store after a scan. Pass the text and the findings of one
 * scan, or their `toJSON()` objects. Only `secretRange`, `startLine`,
 * `startColumn`, `endLine`, `endColumn` and `required` are read. The secret
 * of each required finding in `required` is masked as a finding's secret
 * is, since it can hold a secret too. Each secret is masked where it is,
 * not by its value:
 *
 * - A finding with a `secretRange` is masked in that range.
 * - A finding without one, such as one in decoded text, is masked in the
 *   span that its lines and columns give, which for decoded text is the
 *   encoded value. When that span is not in the text, its whole lines are
 *   masked, from `startLine` through `endLine`, without the line break at
 *   the end.
 * - A finding of a rule that matches only a path, at line 0, masks nothing.
 *
 * Ranges are cut to the text and widened to whole UTF-8 characters. Ranges
 * that overlap or touch are merged, and each merged range is replaced once.
 * At 100, the default, it becomes `REDACTED`. Below 100 it becomes the start
 * of its first secret and `...`: at most that secret's length times
 * (100 - `percent`) percent, rounded half to even, cut back to a whole
 * character and to the start of the next secret in the range, so no part of
 * a later secret is shown. A merged range with a finding that has no
 * `secretRange` becomes `REDACTED` at any percent. Use 100 to hide every
 * secret completely. The match of a finding can hold more of a credential
 * than its secret; this masks the secret, as `redaction` does.
 *
 * A `Uint8Array` gives a new `Uint8Array`. A string is encoded as UTF-8,
 * and the result is decoded as UTF-8.
 *
 * Throws a `TypeError` for an argument of the wrong type, a `RangeError`
 * for a `percent` that is not a whole number from 1 to 100, and a
 * {@link TextEncodingError} for a string with a lone surrogate.
 */
export function redactText(text: string, findings: readonly Position[], percent?: number): string;
/** Returns a copy of the bytes `text` with the secret of each finding masked. */
export function redactText(text: Uint8Array, findings: readonly Position[], percent?: number): Uint8Array<ArrayBuffer>;
/** Returns a copy of `text`, a string or bytes, with the secret of each finding masked. */
export function redactText(text: string | Uint8Array, findings: readonly Position[], percent?: number): string | Uint8Array<ArrayBuffer>;
export function redactText(text: string | Uint8Array, findings: readonly Position[], percent: number = 100): string | Uint8Array<ArrayBuffer> {
  const checkedPercent = checkWhole("percent", percent, 1, 100);
  if (!Array.isArray(findings)) {
    throw new TypeError(`findings must be an array, not ${describe(findings)}`);
  }
  if (typeof text === "string") {
    checkText("text", text);
    return decoder.decode(redact(encoder.encode(text), findings, checkedPercent));
  }
  if (!types.isUint8Array(text)) {
    throw new TypeError(`text must be a string or a Uint8Array, not ${describe(text)}`);
  }
  checkBytes("text", text);
  return redact(text, findings, checkedPercent);
}

/** A finding position as a whole number from 0, or a TypeError. */
function position(value: unknown, name: string, finding: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${finding}.${name} must be a whole number from 0, not ${typeof value === "number" ? value : describe(value)}`);
  }
  return value;
}

/** A span to mask: start, end, the bytes that may be kept, and whether it is an exact secret range. */
type Span = [start: number, end: number, keep: number, exact: boolean];

function redact(data: Uint8Array, findings: readonly Position[], percent: number): Uint8Array<ArrayBuffer> {
  const size = data.length;
  const newlines: number[] = [];
  for (let index = data.indexOf(10); index !== -1; index = data.indexOf(10, index + 1)) {
    newlines.push(index);
  }
  // Where a line starts, counted as columns are: 0 for line 1, else the
  // line break before it.
  const lineStart = (line: number): number | undefined => (line < 1 ? undefined : line === 1 ? 0 : newlines[line - 2]);
  const continuation = (byte: number | undefined): boolean => byte !== undefined && (byte & 0xc0) === 0x80;
  const wholeCharacters = (start: number, end: number): [number, number] => {
    for (let step = 0; step < 3 && start > 0 && continuation(data[start]); step++) {
      start--;
    }
    for (let step = 0; step < 3 && end < size && continuation(data[end]); step++) {
      end++;
    }
    return [start, end];
  };
  const locationSpan = (startLine: number, startColumn: number, endLine: number, endColumn: number): [number, number] | undefined => {
    const base = lineStart(startLine);
    if (base === undefined || startColumn < 1) {
      return undefined;
    }
    const start = base + startColumn - 1;
    let end = size;
    if (endColumn !== 0) {
      // An end column of 0 means that the span crosses the last line
      // break, so it runs to the end of the text.
      const endBase = lineStart(endLine);
      if (endBase === undefined) {
        return undefined;
      }
      end = Math.min(endBase + endColumn, size);
    }
    return start < end ? wholeCharacters(start, end) : undefined;
  };
  const wholeLines = (startLine: number, endLine: number): [number, number] | undefined => {
    if (startLine < 1 || startLine - 2 >= newlines.length) {
      return undefined;
    }
    const start = startLine === 1 ? 0 : (newlines[startLine - 2] as number) + 1;
    let end = size;
    const last = newlines[Math.max(endLine, startLine) - 1];
    if (last !== undefined) {
      end = last > start && data[last - 1] === 13 ? last - 1 : last;
    }
    return start < end ? [start, end] : undefined;
  };
  const spans: Span[] = [];
  const add = (finding: RequiredPosition, name: string): void => {
    if (typeof finding !== "object" || finding === null) {
      throw new TypeError(`${name} must be a finding, not ${describe(finding)}`);
    }
    const range: unknown = finding.secretRange;
    if (range !== null) {
      if (!Array.isArray(range) || range.length !== 2) {
        throw new TypeError(`${name}.secretRange must be null or [start, end], not ${describe(range)}`);
      }
      const rawStart = Math.min(position(range[0], "secretRange[0]", name), size);
      const rawEnd = Math.min(position(range[1], "secretRange[1]", name), size);
      // An empty range masks nothing, even inside a character.
      if (rawStart >= rawEnd) {
        return;
      }
      const [start, end] = wholeCharacters(rawStart, rawEnd);
      let keep = 0;
      if (percent < 100) {
        keep = roundHalfEven(((end - start) * (100 - percent)) / 100);
        while (keep > 0 && keep < end - start && continuation(data[start + keep])) {
          keep--;
        }
      }
      spans.push([start, end, keep, true]);
      return;
    }
    const startLine = position(finding.startLine, "startLine", name);
    const startColumn = position(finding.startColumn, "startColumn", name);
    const endLine = position(finding.endLine, "endLine", name);
    const endColumn = position(finding.endColumn, "endColumn", name);
    if (startLine === 0 && startColumn === 0) {
      return;
    }
    const span = locationSpan(startLine, startColumn, endLine, endColumn) ?? wholeLines(startLine, endLine);
    if (span !== undefined) {
      spans.push([span[0], span[1], 0, false]);
    }
  };
  findings.forEach((finding: Position, index: number) => {
    const name = `findings[${index}]`;
    add(finding, name);
    const required: unknown = finding.required;
    if (required === undefined) {
      return;
    }
    if (!Array.isArray(required)) {
      throw new TypeError(`${name}.required must be an array or undefined, not ${describe(required)}`);
    }
    required.forEach((entry: RequiredPosition, slot: number) => add(entry, `${name}.required[${slot}]`));
  });
  spans.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const parts: Uint8Array[] = [];
  let offset = 0;
  for (let index = 0; index < spans.length; ) {
    const [start, first, keep, exact] = spans[index] as Span;
    let end = first;
    let shown = start + keep;
    let full = percent === 100 || !exact;
    for (index++; index < spans.length && (spans[index] as Span)[0] <= end; index++) {
      const next = spans[index] as Span;
      // Nothing of a later secret is shown.
      shown = Math.min(shown, next[0]);
      end = Math.max(end, next[1]);
      full ||= !next[3];
    }
    parts.push(data.subarray(offset, start));
    if (full) {
      parts.push(REDACTED);
    } else {
      parts.push(data.subarray(start, shown), ELLIPSIS);
    }
    offset = end;
  }
  parts.push(data.subarray(offset));
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** Rounds half to even, as the redaction option does. */
function roundHalfEven(value: number): number {
  const floor = Math.floor(value);
  const fraction = value - floor;
  if (fraction !== 0.5) {
    return fraction < 0.5 ? floor : floor + 1;
  }
  return floor % 2 === 0 ? floor : floor + 1;
}
