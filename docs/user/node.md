# Using Rustleaks from Node.js

The npm package `rustleaks` scans bytes and text for secrets inside a
Node.js program, with the same engine and built-in rules as the `rustleaks`
command.

Its user guide is the package README,
[`bindings/node/README.md`](../../bindings/node/README.md). The same file is
the package page on [npm](https://www.npmjs.com/package/rustleaks). It covers
the requirements, installation, scanning, files and folders, rules, options
and defaults, offsets, findings, errors, budgets, the thread pool, closing,
untrusted content, safe logging, TypeScript, bundlers, examples, common
mistakes, troubleshooting and licenses.

To build the package from a checkout of this repository, see [Building the
packages](../dev/testing.md#building-the-packages).
