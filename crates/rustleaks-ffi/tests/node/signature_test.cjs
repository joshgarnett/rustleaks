"use strict";

// Compares the Node-API declarations in src/node/sys.rs with the Node-API
// headers of each Node line: the functions, the enum constants and the
// structs.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

/**
 * The value of the first environment variable of `names` that is set.
 * @param {...string} names
 * @returns {string}
 */
function env(...names) {
  for (const name of names) {
    const value = process.env[name];
    if (value) {
      return value;
    }
  }
  throw new Error(`the test needs ${names.join(" or ")} in its environment`);
}

const file = (runfilesPath) => path.join(env("RUNFILES_DIR", "TEST_SRCDIR"), ...runfilesPath.split("/"));

// The Rust type for each C parameter type of the headers.
const TYPES = {
  "napi_env": "napi_env",
  "node_api_basic_env": "napi_env",
  "napi_value": "napi_value",
  "napi_value*": "*mut napi_value",
  "napi_callback_info": "napi_callback_info",
  "napi_deferred": "napi_deferred",
  "napi_deferred*": "*mut napi_deferred",
  "napi_async_work": "napi_async_work",
  "napi_async_work*": "*mut napi_async_work",
  "napi_valuetype*": "*mut napi_valuetype",
  "napi_typedarray_type*": "*mut napi_typedarray_type",
  "const napi_type_tag*": "*const napi_type_tag",
  "const napi_property_descriptor*": "*const napi_property_descriptor",
  "napi_finalize": "napi_finalize",
  "node_api_basic_finalize": "napi_finalize",
  "napi_async_execute_callback": "napi_async_execute_callback",
  "napi_async_complete_callback": "napi_async_complete_callback",
  "napi_callback": "napi_callback",
  "napi_property_attributes": "napi_property_attributes",
  "uint64_t": "u64",
  "size_t": "usize",
  "size_t*": "*mut usize",
  "uint32_t": "u32",
  "uint32_t*": "*mut u32",
  "double": "f64",
  "double*": "*mut f64",
  "bool*": "*mut bool",
  "char*": "*mut c_char",
  "const char*": "*const c_char",
  "void*": "*mut c_void",
  "void**": "*mut *mut c_void",
};

const sysSource = () => fs.readFileSync(file(env("SYS_RS")), "utf8");

function declared() {
  const source = sysSource();
  const block = source.split("\nnode_api! {\n")[1].split("\n}\n")[0];
  const functions = new Map();
  for (const match of block.matchAll(/fn (\w+)\(([^)]*)\);/g)) {
    const types = match[2]
      .split(",")
      .map((part) => part.trim())
      .filter((part) => part !== "")
      .map((part) => part.slice(part.indexOf(":") + 1).trim());
    functions.set(match[1], types);
  }
  return functions;
}

// The text of the headers without comments.
function headerText(paths) {
  return paths
    .map((each) => fs.readFileSync(file(each), "utf8"))
    .join("\n")
    .replace(/\/\/[^\n]*/g, "")
    .replace(/\/\*[\s\S]*?\*\//g, "");
}

// A C type as the TYPES keys spell it: `const char *` is `const char*`.
const cType = (type) => type.replace(/\s+/g, " ").replace(/\s*\*\s*/g, "* ").replace(/\* \*/g, "**").trim();

function headerFunctions(paths) {
  const text = headerText(paths);
  const functions = new Map();
  for (const match of text.matchAll(/NAPI_EXTERN\s+(\w+)\s+NAPI_CDECL\s+(\w+)\s*\(([^)]*)\)/g)) {
    const params = match[3]
      .split(",")
      .map((part) => part.replace(/\s+/g, " ").trim())
      .map((part) => part.replace(/\s*\*\s*/g, "* ").replace(/\* \*/g, "**").trim())
      .map((part) => part.replace(/\s+\w+$/, "").replace(/\*\s*$/, "*").trim());
    functions.set(match[2], { result: match[1], params });
  }
  return functions;
}

// The value of a constant expression of numbers and enum members joined by
// `<<` and `|`.
function evaluate(expression, members) {
  return expression.split("|").reduce((value, part) => {
    const [base, shift] = part.split("<<").map((word) => word.trim());
    const number = members.has(base) ? members.get(base) : Number(base);
    assert.ok(Number.isInteger(number), `cannot read ${expression}`);
    return value | (shift === undefined ? number : number << Number(shift));
  }, 0);
}

// The members of a C enum and their values. A member without a value is
// one more than the member before it.
function enumMembers(paths, name) {
  const match = headerText(paths).match(new RegExp(`typedef enum \\{([^}]*)\\} ${name};`));
  assert.ok(match, `no enum ${name} in the headers`);
  const members = new Map();
  let next = 0;
  for (const entry of match[1].replace(/#[^\n]*/g, "").split(",")) {
    const [member, expression] = entry.split("=").map((part) => part.trim());
    if (member === "") {
      continue;
    }
    const value = expression === undefined ? next : evaluate(expression, members);
    members.set(member, value);
    next = value + 1;
  }
  return members;
}

// The `pub const NAPI_*` constants of sys.rs with their enum type.
function rustConstants() {
  return Array.from(sysSource().matchAll(/^pub const (NAPI_\w+): (\w+) = ([^;]+);/gm), (match) => ({
    name: match[1],
    type: match[2],
    value: evaluate(match[3], new Map()),
  }));
}

// The fields of a C struct as [name, type] pairs.
function headerStruct(paths, name) {
  const match = headerText(paths).match(new RegExp(`typedef struct \\{([^}]*)\\} ${name};`));
  assert.ok(match, `no struct ${name} in the headers`);
  return match[1]
    .split(";")
    .map((field) => cType(field))
    .filter((field) => field !== "")
    .map((field) => {
      const [, type, member] = field.match(/^(.*?)\s*(\w+)$/);
      return [member, type];
    });
}

// The fields of a `#[repr(C)]` struct of sys.rs as [name, type] pairs.
function rustStruct(name) {
  const match = sysSource().match(new RegExp(`#\\[repr\\(C\\)\\]\\n(?:#\\[[^\\n]*\\]\\n)*pub struct ${name} \\{([^}]*)\\}`));
  assert.ok(match, `${name} is not a #[repr(C)] struct in sys.rs`);
  return Array.from(match[1].matchAll(/^\s*pub (\w+): ([^,]+),$/gm), (field) => [field[1], field[2].trim()]);
}

for (const line of ["24", "26"]) {
  test(`sys.rs matches the Node ${line} Node-API headers`, () => {
    const paths = env(`NODE${line}_API_HEADERS`).split(" ");
    const headers = headerFunctions(paths);
    const rust = declared();
    assert.ok(rust.size > 20);
    for (const [name, types] of rust) {
      const header = headers.get(name);
      assert.ok(header, `${name} is not in the Node ${line} headers`);
      assert.equal(header.result, "napi_status", name);
      assert.deepEqual(types, header.params.map((type) => TYPES[type] ?? `unknown C type ${type}`), name);
    }
    // Each enum constant of sys.rs has the value of the header member of
    // the same name in the enum of its type.
    const constants = rustConstants();
    assert.ok(constants.length >= 10);
    for (const { name, type, value } of constants) {
      const members = enumMembers(paths, type);
      assert.equal(members.get(name.toLowerCase()), value, `${name} in ${type}`);
    }
    // The structs that sys.rs declares have the fields of the headers, in
    // the same order and with the same types.
    for (const name of ["napi_property_descriptor", "napi_type_tag"]) {
      const header = headerStruct(paths, name).map(([member, type]) => [member, TYPES[type] ?? `unknown C type ${type}`]);
      assert.deepEqual(rustStruct(name), header, name);
    }
  });
}
