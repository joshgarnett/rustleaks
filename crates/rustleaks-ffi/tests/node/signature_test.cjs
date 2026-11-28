"use strict";

// Compares the Node-API declarations in src/node/sys.rs with the Node-API
// headers of each Node line.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const root = process.env.RUNFILES_DIR || process.env.TEST_SRCDIR;
const file = (runfilesPath) => path.join(root, ...runfilesPath.split("/"));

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

function declared() {
  const source = fs.readFileSync(file(process.env.SYS_RS), "utf8");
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

function headerFunctions(paths) {
  const text = paths
    .map((each) => fs.readFileSync(file(each), "utf8"))
    .join("\n")
    .replace(/\/\/[^\n]*/g, "")
    .replace(/\/\*[\s\S]*?\*\//g, "");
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

function enumValues(paths, name) {
  const text = paths.map((each) => fs.readFileSync(file(each), "utf8")).join("\n");
  const body = text.match(new RegExp(`typedef enum \\{([^}]*)\\} ${name};`))[1];
  return body
    .replace(/\/\/[^\n]*/g, "")
    .replace(/#[^\n]*/g, "")
    .split(",")
    .map((entry) => entry.trim().split(/\s/)[0])
    .filter((entry) => entry !== "");
}

for (const line of ["24", "26"]) {
  test(`sys.rs matches the Node ${line} Node-API headers`, () => {
    const paths = process.env[`NODE${line}_API_HEADERS`].split(" ");
    const headers = headerFunctions(paths);
    const rust = declared();
    assert.ok(rust.size > 20);
    for (const [name, types] of rust) {
      const header = headers.get(name);
      assert.ok(header, `${name} is not in the Node ${line} headers`);
      assert.equal(header.result, "napi_status", name);
      assert.deepEqual(types, header.params.map((type) => TYPES[type] ?? `unknown C type ${type}`), name);
    }
    // The enum values that sys.rs names.
    const status = enumValues(paths, "napi_status");
    assert.equal(status.indexOf("napi_ok"), 0);
    assert.equal(status.indexOf("napi_generic_failure"), 9);
    assert.equal(status.indexOf("napi_pending_exception"), 10);
    assert.equal(status.indexOf("napi_cancelled"), 11);
    const kinds = enumValues(paths, "napi_valuetype");
    assert.deepEqual(
      ["napi_undefined", "napi_number", "napi_string", "napi_object", "napi_external"].map((kind) => kinds.indexOf(kind)),
      [0, 3, 4, 6, 8],
    );
    const arrays = enumValues(paths, "napi_typedarray_type");
    assert.deepEqual([arrays.indexOf("napi_uint8_array"), arrays.indexOf("napi_float64_array")], [1, 8]);
  });
}
