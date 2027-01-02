#!/usr/bin/env bash
# Prints the npm dist-tag that a release version of a package gets.
#
# Usage: dist_tag.sh NODE VERSION DOCUMENT
#
# - NODE is the bin/node of an unpacked Linux or macOS Node release archive,
#   such as the pinned Node 24. The script orders versions with the semver
#   module of the npm in that archive,
#   lib/node_modules/npm/node_modules/semver, so that it orders pre-releases
#   as npm does. sort -V does not.
# - VERSION is the release version, such as 0.3.0 or 0.3.0-alpha.3, with no
#   v prefix and no build metadata.
# - DOCUMENT is a file that holds the package document that the registry
#   serves for the package, https://registry.npmjs.org/<name>.
#
# The rule never moves a dist-tag back to an older version:
#
# - A stable version gets latest when it is not older than the version
#   that latest names, and latest-MAJOR.MINOR otherwise. latest must name a
#   stable version. When it gets latest and next names an older version,
#   next moves to it too, so that next never names a version older than
#   latest. When next is set, it must name a semantic version.
# - A pre-release gets next when next names no version or one that is not
#   newer, and next-MAJOR.MINOR otherwise, as a back-port of a stable
#   version gets latest-MAJOR.MINOR. When next is set, it must name a
#   semantic version.
#
# The same version again, as on a rerun after a partial publish, gets the
# same dist-tag. No dist-tag that the rule prints reads as a version range,
# which npm refuses as a dist-tag.
#
# The dist-tag to publish with goes to standard output, on one line. When
# next also moves to the version, a second line holds next; the publish job
# adds it with npm dist-tag after the publish. On a problem the script
# prints one line to standard error and exits 1. The line starts with
# "dist_tag.sh: ", and registry text in it is quoted, with each character
# outside printable ASCII replaced by "?", so that it cannot start a
# workflow command. A wrong number of arguments exits 2, and a NODE that
# cannot start exits as env does.
#
# dist_tag_test.py runs the script with the pinned Node and package
# documents of its own.

set -euo pipefail

if [[ "$#" -ne 3 ]]; then
  echo "usage: dist_tag.sh NODE VERSION DOCUMENT" >&2
  exit 2
fi
node="$1"
semver="$(dirname "${node}")/../lib/node_modules/npm/node_modules/semver"

# Node reads no options or module folders from the environment here. The
# program is in single quotes, so the shell expands nothing in it.
# shellcheck disable=SC2016
exec env -u NODE_OPTIONS -u NODE_PATH "${node}" -e '
"use strict";
const fs = require("fs");
const [semverPath, version, documentPath] = process.argv.slice(1);

// Registry text in a message: printable ASCII only, so it holds no line
// break.
const shown = (value) => JSON.stringify(value).replace(/[^\x20-\x7e]/g, "?");
const fail = (message) => {
  process.stderr.write(`dist_tag.sh: ${message}\n`);
  process.exit(1);
};
let semver;
try {
  semver = require(semverPath);
} catch {
  fail("cannot load the semver module of the npm next to NODE");
}
// A version as npm writes it: valid, with no v prefix, spaces or build
// metadata, because semver.valid returns the version without them.
const exact = (value) => typeof value === "string" && semver.valid(value) === value;

if (!exact(version)) {
  fail(`${shown(version)} is not a release version`);
}
let document;
try {
  document = JSON.parse(fs.readFileSync(documentPath, "utf8"));
} catch (error) {
  fail(`cannot read the package document: ${shown(error.message)}`);
}
if (document === null || typeof document !== "object" || Array.isArray(document)) {
  fail("the package document is not a JSON object");
}
const name = typeof document.name === "string" ? shown(document.name) : "the package";
const tags = document["dist-tags"] ?? {};
if (tags === null || typeof tags !== "object" || Array.isArray(tags)) {
  fail(`${name} has dist-tags that are not a JSON object`);
}
const tagged = (tag) => (Object.hasOwn(tags, tag) ? tags[tag] : undefined);
const line = `${semver.major(version)}.${semver.minor(version)}`;

let tag;
let moved;
if (semver.prerelease(version) === null) {
  const latest = tagged("latest");
  if (latest === undefined) {
    fail(`${name} has no dist-tag latest`);
  }
  if (!exact(latest) || semver.prerelease(latest) !== null) {
    fail(`${name}: dist-tag latest names ${shown(latest)}, not a stable version`);
  }
  tag = semver.gte(version, latest) ? "latest" : `latest-${line}`;
  const next = tagged("next");
  if (next !== undefined && !exact(next)) {
    fail(`${name}: dist-tag next names ${shown(next)}, not a semantic version`);
  }
  if (tag === "latest" && next !== undefined && semver.lt(next, version)) {
    moved = "next";
  }
} else {
  const next = tagged("next");
  if (next !== undefined && !exact(next)) {
    fail(`${name}: dist-tag next names ${shown(next)}, not a semantic version`);
  }
  tag = next === undefined || semver.gte(version, next) ? "next" : `next-${line}`;
}
if (semver.validRange(tag) !== null) {
  fail(`the dist-tag ${tag} reads as a version range`);
}
process.stdout.write(moved === undefined ? `${tag}\n` : `${tag}\n${moved}\n`);
' -- "${semver}" "$2" "$3"
