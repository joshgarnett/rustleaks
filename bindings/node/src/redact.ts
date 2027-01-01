// The redaction helper: masks the secrets of findings in scanned text. It
// runs in JavaScript and needs no addon.

import { types } from "node:util";

import { checkBytes, checkText, checkWhole, describe } from "./options";
import type { FindingJSON } from "./types";

/** The fields of a finding that redactText reads. */
type Position = Pick<FindingJSON, "secretRange" | "startLine" | "endLine">;

const encoder = new TextEncoder();
// ignoreBOM keeps a byte order mark at the start of the text.
const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
const REDACTED = encoder.encode("REDACTED");
const ELLIPSIS = encoder.encode("...");

/**
 * Returns a copy of `text` with the secret of each finding masked, for text
 * that you log or store after a scan. Pass the text and the findings of one
 * scan, or their `toJSON()` objects. Only `secretRange`, `startLine` and
 * `endLine` are read.
 *
 * For a finding with a `secretRange`, that range is masked. A finding
 * without one, such as one in decoded text, has its whole lines masked,
 * from `startLine` through `endLine`, without the line break at the end,
 * because its secret is not in the text as written. A finding of a rule
 * that matches only a path masks nothing. Ranges outside the text are cut
 * to it. Ranges that overlap or touch are merged, and each merged range is
 * replaced as the `redaction` option replaces a secret: at 100, the
 * default, with `REDACTED`, below 100 with its first bytes and `...`. The
 * match of a finding can hold more of a credential than its secret; this
 * masks the secret, as `redaction` does.
 *
 * A `Uint8Array` gives a new `Uint8Array`. A string is encoded as UTF-8,
 * and the result is decoded with invalid bytes replaced by U+FFFD, because
 * a partial mask can end inside a character.
 *
 * Throws a `TypeError` for an argument of the wrong type, a `RangeError`
 * for a `percent` that is not a whole number from 0 to 100, and a
 * {@link TextEncodingError} for a string with a lone surrogate.
 */
export function redactText(text: string, findings: readonly Position[], percent?: number): string;
/** Returns a copy of the bytes `text` with the secret of each finding masked. */
export function redactText(text: Uint8Array, findings: readonly Position[], percent?: number): Uint8Array<ArrayBuffer>;
/** Returns a copy of `text`, a string or bytes, with the secret of each finding masked. */
export function redactText(text: string | Uint8Array, findings: readonly Position[], percent?: number): string | Uint8Array<ArrayBuffer>;
export function redactText(text: string | Uint8Array, findings: readonly Position[], percent: number = 100): string | Uint8Array<ArrayBuffer> {
  const checkedPercent = checkWhole("percent", percent, 0, 100);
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
function position(value: unknown, name: string, index: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`findings[${index}].${name} must be a whole number from 0, not ${typeof value === "number" ? value : describe(value)}`);
  }
  return value;
}

function redact(data: Uint8Array, findings: readonly Position[], percent: number): Uint8Array<ArrayBuffer> {
  let newlines: number[] | undefined;
  // The span of lines start through end, counted from 1, without the last
  // line break.
  const lines = (start: number, end: number): [number, number] | undefined => {
    if (start < 1) {
      return undefined;
    }
    if (newlines === undefined) {
      newlines = [];
      for (let index = data.indexOf(10); index !== -1; index = data.indexOf(10, index + 1)) {
        newlines.push(index);
      }
    }
    const first = start - 1;
    const last = Math.max(end, start) - 1;
    let from = 0;
    if (first > 0) {
      const previous = newlines[first - 1];
      if (previous === undefined) {
        return undefined;
      }
      from = previous + 1;
    }
    const to = newlines[last] ?? data.length;
    return from < to ? [from, to] : undefined;
  };
  const size = data.length;
  const spans: [number, number][] = [];
  findings.forEach((finding: Position, index: number) => {
    if (typeof finding !== "object" || finding === null) {
      throw new TypeError(`findings[${index}] must be a finding, not ${describe(finding)}`);
    }
    const range: unknown = finding.secretRange;
    if (range === null) {
      const span = lines(position(finding.startLine, "startLine", index), position(finding.endLine, "endLine", index));
      if (span !== undefined) {
        spans.push(span);
      }
      return;
    }
    if (!Array.isArray(range) || range.length !== 2) {
      throw new TypeError(`findings[${index}].secretRange must be null or [start, end], not ${describe(range)}`);
    }
    const start = Math.min(position(range[0], "secretRange[0]", index), size);
    const end = Math.min(position(range[1], "secretRange[1]", index), size);
    if (start < end) {
      spans.push([start, end]);
    }
  });
  spans.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const parts: Uint8Array[] = [];
  let offset = 0;
  for (let index = 0; index < spans.length; ) {
    const span = spans[index] as [number, number];
    const start = span[0];
    let end = span[1];
    for (index++; index < spans.length && (spans[index] as [number, number])[0] <= end; index++) {
      end = Math.max(end, (spans[index] as [number, number])[1]);
    }
    parts.push(data.subarray(offset, start));
    if (percent === 100) {
      parts.push(REDACTED);
    } else {
      parts.push(data.subarray(start, start + roundHalfEven(((end - start) * (100 - percent)) / 100)), ELLIPSIS);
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
