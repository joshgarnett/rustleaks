"use strict";

// Reads the result buffer of the Node addon, as described in
// src/node/pack.rs. The tests use it; the package has its own reader.

// The slot numbers of the layout. src/node/pack.rs owns them: these are
// its HEADER_SLOTS, RECORD_SLOTS, REQUIRED_SLOTS, H_*, R_* and Q_* constants.
const HEADER = 20;
const RECORD = 24;
const REQUIRED = 17;
const H_FORMAT = 0;
const H_TERMINATION = 1;
const H_BUDGET = 2;
const H_LIMIT = 3;
const H_CONSUMED = 4;
const H_REQUESTED = 5;
const H_USAGE = 6;
const H_FINDINGS = 12;
const H_STRINGS = 13;
const H_TAGS = 14;
const H_BYTES_OFFSET = 15;
const H_REQUIRED = 17;
const R_RULE_ID = 0;
const R_DESCRIPTION = 1;
const R_TAG_START = 2;
const R_TAG_COUNT = 3;
const R_SECRET = 4;
const R_MATCH = 6;
const R_LINE = 8;
const R_LOCATION = 10;
const R_SECRET_RANGE = 14;
const R_MATCH_RANGE = 16;
const R_ENTROPY = 18;
const R_REQUIRED_START = 19;
const R_REQUIRED_COUNT = 20;
const R_FINGERPRINT = 21;
const R_LAST = 22;
const Q_RULE_ID = 0;
const Q_SECRET = 1;
const Q_MATCH = 3;
const Q_LINE = 5;
const Q_LOCATION = 7;
const Q_SECRET_RANGE = 11;
const Q_MATCH_RANGE = 13;
const Q_LAST = 15;

function read(buffer) {
  const header = new Float64Array(buffer, 0, HEADER);
  const findings = header[H_FINDINGS];
  const strings = header[H_STRINGS];
  const bytesOffset = header[H_BYTES_OFFSET];
  const slots = new Float64Array(buffer, 0, bytesOffset / 8);
  const bytes = new Uint8Array(buffer, bytesOffset);
  const decoder = new TextDecoder();
  const text = (offset, length) => decoder.decode(bytes.subarray(offset, offset + length));
  const table = [];
  for (let index = 0; index < strings; index += 1) {
    table.push(text(slots[HEADER + 2 * index], slots[HEADER + 2 * index + 1]));
  }
  const records = HEADER + 2 * strings;
  const tags = records + RECORD * findings;
  const requiredRecords = tags + header[H_TAGS];
  const list = [];
  for (let index = 0; index < findings; index += 1) {
    const at = records + RECORD * index;
    const slot = (offset) => slots[at + offset];
    const range = (offset) => (slot(offset) < 0 ? null : [slot(offset), slot(offset + 1)]);
    const tagStart = tags + slot(R_TAG_START);
    const requiredFindings = [];
    for (let each = 0; each < slot(R_REQUIRED_COUNT); each += 1) {
      const q = requiredRecords + REQUIRED * (slot(R_REQUIRED_START) + each);
      const value = (offset) => slots[q + offset];
      const pair = (offset) => (value(offset) < 0 ? null : [value(offset), value(offset + 1)]);
      requiredFindings.push({
        ruleId: table[value(Q_RULE_ID)],
        secret: text(value(Q_SECRET), value(Q_SECRET + 1)),
        match: text(value(Q_MATCH), value(Q_MATCH + 1)),
        line: text(value(Q_LINE), value(Q_LINE + 1)),
        startLine: value(Q_LOCATION),
        endLine: value(Q_LOCATION + 1),
        startColumn: value(Q_LOCATION + 2),
        endColumn: value(Q_LOCATION + 3),
        lastLine: value(Q_LAST),
        lastColumn: value(Q_LAST + 1),
        secretRange: pair(Q_SECRET_RANGE),
        matchRange: pair(Q_MATCH_RANGE),
      });
    }
    list.push({
      ruleId: table[slot(R_RULE_ID)],
      description: table[slot(R_DESCRIPTION)],
      fingerprint: table[slot(R_FINGERPRINT)],
      tags: Array.from(slots.subarray(tagStart, tagStart + slot(R_TAG_COUNT)), (tag) => table[tag]),
      secret: text(slot(R_SECRET), slot(R_SECRET + 1)),
      match: text(slot(R_MATCH), slot(R_MATCH + 1)),
      line: text(slot(R_LINE), slot(R_LINE + 1)),
      lineOffset: slot(R_LINE),
      startLine: slot(R_LOCATION),
      endLine: slot(R_LOCATION + 1),
      startColumn: slot(R_LOCATION + 2),
      endColumn: slot(R_LOCATION + 3),
      lastLine: slot(R_LAST),
      lastColumn: slot(R_LAST + 1),
      secretRange: range(R_SECRET_RANGE),
      matchRange: range(R_MATCH_RANGE),
      entropy: slot(R_ENTROPY),
      requiredFindings,
    });
  }
  return {
    format: header[H_FORMAT],
    termination: header[H_TERMINATION],
    budget: header[H_BUDGET],
    limit: header[H_LIMIT],
    consumed: header[H_CONSUMED],
    requested: header[H_REQUESTED],
    usage: Array.from(header.subarray(H_USAGE, H_USAGE + 6)),
    required: header[H_REQUIRED],
    findings: list,
  };
}

// Option slots: NaN leaves a setting as it is.
function slots(count, values = {}) {
  const array = new Float64Array(count).fill(Number.NaN);
  for (const [slot, value] of Object.entries(values)) {
    array[Number(slot)] = value;
  }
  return array;
}

const engineSlots = (values) => slots(13, values);
const scanSlots = (values) => slots(10, values);

// The addon file named by an environment variable, as a runfiles path.
function addonPath(variable) {
  const root = process.env.RUNFILES_DIR || process.env.TEST_SRCDIR;
  const runfilesPath = process.env[variable];
  if (!root || !runfilesPath) {
    throw new Error(`RUNFILES_DIR or TEST_SRCDIR, and ${variable}, must be set`);
  }
  return require("node:path").join(root, ...runfilesPath.split("/"));
}

module.exports = { addonPath, engineSlots, read, scanSlots };
