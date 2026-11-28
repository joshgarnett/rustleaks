"use strict";

// Writes bindings/node/README.md, the npm package page, from the Node guide
// in docs/user/node.md. Run it from the repository root with:
//
//   bazelisk run //bindings/node:readme
//
// The package tests fail when the README differs from what this writes. The
// transform is fixed:
//
// - the title becomes "rustleaks for Node.js";
// - the text between the "npm-readme: skip" and "npm-readme: end skip"
//   comments is left out;
// - links relative to the guide become absolute GitHub links, because the
//   same bytes are read on npm and on GitHub; links to a heading of the
//   guide point at that heading of the guide on GitHub;
// - a license section is added at the end.

const fs = require("node:fs");
const path = require("node:path");

const GUIDE = "docs/user/node.md";
const README = "bindings/node/README.md";
const REPOSITORY = "https://github.com/joshgarnett/rustleaks";
const REF = "main";
const TITLE = "# rustleaks for Node.js";

const HEADER = `<!-- Generated from ${GUIDE} by \`bazelisk run //bindings/node:readme\`. Edit the guide, not this file. -->\n`;

const LICENSE = `
## License

The JavaScript code of this package is under the MIT license. Each
\`@rustleaks/binding-*\` platform package holds the native addon and a
\`THIRD_PARTY_NOTICES.txt\` with the license texts and notices of the code
that the addon links.

The code lives in \`bindings/node/\` of
[joshgarnett/rustleaks](${REPOSITORY}).
Report issues and send pull requests there.
`;

const SKIP = "<!-- npm-readme: skip -->";
const END_SKIP = "<!-- npm-readme: end skip -->";

// The target of an inline Markdown link: the text after "](" up to ")".
const LINK = /\]\(([^)\s]+)\)/g;

/** The absolute link for a link target of the guide. */
function absolute(target) {
  if (/^[a-z][a-z0-9+.-]*:/.test(target)) {
    return target;
  }
  if (target.startsWith("#")) {
    return `${REPOSITORY}/blob/${REF}/${GUIDE}${target}`;
  }
  const hash = target.indexOf("#");
  const file = hash === -1 ? target : target.slice(0, hash);
  const anchor = hash === -1 ? "" : target.slice(hash);
  const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(GUIDE), file));
  if (resolved.startsWith("../")) {
    throw new Error(`the link ${JSON.stringify(target)} leaves the repository`);
  }
  const folder = file.endsWith("/");
  return `${REPOSITORY}/${folder ? "tree" : "blob"}/${REF}/${resolved.replace(/\/$/, "")}${folder ? "/" : ""}${anchor}`;
}

/** The README for the text of the guide. */
function render(guide) {
  const lines = guide.split(/(?<=\n)/);
  if (lines.length === 0 || !lines[0].startsWith("# ")) {
    throw new Error("the guide does not start with a title");
  }
  const kept = [`${TITLE}\n`];
  let skipping = false;
  let fenced = false;
  for (let line of lines.slice(1)) {
    const marker = line.trim();
    if (marker === SKIP) {
      if (skipping) {
        throw new Error("the guide opens a skipped part twice");
      }
      skipping = true;
    } else if (marker === END_SKIP) {
      if (!skipping) {
        throw new Error("the guide ends a skipped part that it did not open");
      }
      skipping = false;
    } else if (skipping) {
      continue;
    } else if (marker === "" && !fenced && kept.at(-1).trim() === "") {
      // Outside code blocks a run of blank lines becomes one, such as the
      // blank lines on both sides of a skipped part.
      continue;
    } else {
      if (marker.startsWith("```")) {
        fenced = !fenced;
      }
      if (!fenced) {
        line = line.replace(LINK, (_match, target) => `](${absolute(target)})`);
      }
      kept.push(line);
    }
  }
  if (skipping) {
    throw new Error("the guide does not end its skipped part");
  }
  return `${HEADER}\n${kept.join("").replace(/\n+$/, "")}\n${LICENSE}`;
}

function main() {
  const root = process.env.BUILD_WORKSPACE_DIRECTORY;
  if (!root) {
    process.stderr.write("run this with bazelisk run //bindings/node:readme\n");
    return 2;
  }
  const guide = fs.readFileSync(path.join(root, GUIDE), "utf8");
  fs.writeFileSync(path.join(root, README), render(guide));
  process.stdout.write(`wrote ${README}\n`);
  return 0;
}

if (require.main === module) {
  process.exitCode = main();
}

module.exports = { HEADER, LICENSE, render };
