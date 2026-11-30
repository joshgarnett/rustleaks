"use strict";

// A read-only npm registry on 127.0.0.1 that serves a folder of packed
// tarballs, so that npm installs them as it would from registry.npmjs.org:
// it reads each package document, follows the optional dependencies, skips
// the platform packages whose os, cpu and libc do not match, and downloads
// only the tarballs it needs. Nothing else is reachable.

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const zlib = require("node:zlib");

// Returns the entries of a gzip-compressed tar file as { name, mode, data }.
// npm writes ustar entries with a "package/" prefix and, for long names, a
// pax header, which this reads too.
function readTar(file) {
  const bytes = zlib.gunzipSync(fs.readFileSync(file));
  const entries = [];
  let pax = {};
  let offset = 0;
  const field = (start, length) => {
    const raw = bytes.subarray(offset + start, offset + start + length);
    const end = raw.indexOf(0);
    return raw.subarray(0, end === -1 ? raw.length : end).toString("utf8");
  };
  while (offset + 512 <= bytes.length) {
    if (bytes.subarray(offset, offset + 512).every((byte) => byte === 0)) {
      break;
    }
    const size = Number.parseInt(field(124, 12).trim() || "0", 8);
    const type = field(156, 1) || "0";
    const prefix = field(345, 155);
    const name = pax.path || (prefix ? `${prefix}/${field(0, 100)}` : field(0, 100));
    const mode = Number.parseInt(field(100, 8).trim() || "0", 8);
    const data = bytes.subarray(offset + 512, offset + 512 + size);
    offset += 512 + Math.ceil(size / 512) * 512;
    if (type === "x") {
      pax = {};
      for (const record of data.toString("utf8").split("\n")) {
        const match = /^\d+ ([^=]+)=(.*)$/.exec(record);
        if (match) {
          pax[match[1]] = match[2];
        }
      }
      continue;
    }
    pax = {};
    entries.push({ name, type, mode, data: Buffer.from(data) });
  }
  return entries;
}

// Reads the package.json of a packed tarball and its registry integrity.
function readPackage(file) {
  const entries = readTar(file);
  const manifest = entries.find((entry) => entry.name === "package/package.json");
  if (!manifest) {
    throw new Error(`${path.basename(file)} has no package/package.json`);
  }
  const bytes = fs.readFileSync(file);
  return {
    file,
    entries,
    manifest: JSON.parse(manifest.data.toString("utf8")),
    integrity: `sha512-${crypto.createHash("sha512").update(bytes).digest("base64")}`,
    shasum: crypto.createHash("sha1").update(bytes).digest("hex"),
  };
}

// Serves the tarballs of `directory`. Each request is appended to `log` as
// one JSON line: { name, tarball }.
class Registry {
  constructor(directory, log) {
    this.packages = new Map();
    for (const name of fs.readdirSync(directory).sort()) {
      if (name.endsWith(".tgz")) {
        const read = readPackage(path.join(directory, name));
        if (this.packages.has(read.manifest.name)) {
          throw new Error(`${directory} has two tarballs of ${read.manifest.name}`);
        }
        this.packages.set(read.manifest.name, read);
      }
    }
    this.log = log;
    this.server = http.createServer((request, response) => this.handle(request, response));
  }

  start() {
    return new Promise((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(0, "127.0.0.1", () => {
        const address = /** @type {import("node:net").AddressInfo} */ (this.server.address());
        this.url = `http://127.0.0.1:${address.port}/`;
        resolve(this.url);
      });
    });
  }

  record(name, tarball) {
    fs.appendFileSync(this.log, `${JSON.stringify({ name, tarball })}\n`);
  }

  handle(request, response) {
    const url = new URL(request.url, "http://127.0.0.1");
    const send = (status, body, type) => {
      response.writeHead(status, { "content-type": type, "content-length": body.length });
      response.end(body);
    };
    const tarball = /^\/-\/(.+\.tgz)$/.exec(url.pathname);
    if (tarball) {
      const read = [...this.packages.values()].find((entry) => path.basename(entry.file) === tarball[1]);
      this.record(read ? read.manifest.name : tarball[1], true);
      if (!read) {
        send(404, Buffer.from('{"error":"not found"}'), "application/json");
        return;
      }
      send(200, fs.readFileSync(read.file), "application/octet-stream");
      return;
    }
    const name = decodeURIComponent(url.pathname.slice(1));
    this.record(name, false);
    const read = this.packages.get(name);
    if (!read) {
      send(404, Buffer.from('{"error":"not found"}'), "application/json");
      return;
    }
    const { version } = read.manifest;
    const document = {
      name,
      "dist-tags": { latest: version },
      versions: {
        [version]: {
          ...read.manifest,
          _id: `${name}@${version}`,
          dist: {
            integrity: read.integrity,
            shasum: read.shasum,
            tarball: `${this.url}-/${path.basename(read.file)}`,
          },
        },
      },
    };
    send(200, Buffer.from(JSON.stringify(document)), "application/json");
  }
}

// Run as `node registry.cjs DIRECTORY LOG`, the registry serves until it is
// killed and prints its URL as the first line of its output. The test runs
// it in its own process, because the test waits for npm synchronously.
if (require.main === module) {
  const registry = new Registry(process.argv[2], process.argv[3]);
  registry.start().then((url) => process.stdout.write(`${url}\n`));
}

module.exports = { Registry, readPackage, readTar };
