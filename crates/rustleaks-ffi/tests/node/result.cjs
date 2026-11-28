"use strict";

// Reads the result buffer of the Node addon, as described in
// src/node/pack.rs. The tests use it; the package has its own reader.

const HEADER = 20;
const RECORD = 20;

function read(buffer) {
  const header = new Float64Array(buffer, 0, HEADER);
  const findings = header[12];
  const strings = header[13];
  const bytesOffset = header[15];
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
  const list = [];
  for (let index = 0; index < findings; index += 1) {
    const at = records + RECORD * index;
    const range = (slot) => (slots[at + slot] < 0 ? null : [slots[at + slot], slots[at + slot + 1]]);
    list.push({
      ruleId: table[slots[at]],
      description: table[slots[at + 1]],
      tags: Array.from(slots.subarray(tags + slots[at + 2], tags + slots[at + 2] + slots[at + 3]), (tag) => table[tag]),
      secret: text(slots[at + 4], slots[at + 5]),
      match: text(slots[at + 6], slots[at + 7]),
      line: text(slots[at + 8], slots[at + 9]),
      lineOffset: slots[at + 8],
      startLine: slots[at + 10],
      endLine: slots[at + 11],
      startColumn: slots[at + 12],
      endColumn: slots[at + 13],
      secretRange: range(14),
      matchRange: range(16),
      entropy: slots[at + 18],
    });
  }
  return {
    format: header[0],
    termination: header[1],
    budget: header[2],
    limit: header[3],
    consumed: header[4],
    requested: header[5],
    usage: Array.from(header.subarray(6, 12)),
    required: header[17],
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
  return require("node:path").join(root, ...process.env[variable].split("/"));
}

module.exports = { addonPath, engineSlots, read, scanSlots };
