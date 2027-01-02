# Using Rustleaks from Node.js

The npm package `rustleaks` scans bytes and text for secrets inside a
Node.js program, with the same engine and built-in rules as the `rustleaks`
command.

Its user guide is the package README,
[`bindings/node/README.md`](../../bindings/node/README.md). The same file is
the package page on [npm](https://www.npmjs.com/package/rustleaks). It covers
the requirements, installation, scanning, files and folders, rules, options
and defaults, offsets, findings, errors, budgets, the thread pool, closing,
untrusted content, safe logging and masking secrets in scanned text,
TypeScript, bundlers, examples, common mistakes, troubleshooting and
licenses.

To build the package from a checkout of this repository, see [Building the
packages](../dev/testing.md#building-the-packages).

## Sections of the package README

Published package pages link to the headings below, so keep them. Each one
points to the same section of the package README.

### Choosing rules

See [Choosing rules](../../bindings/node/README.md#choosing-rules).

### Scanning files and folders

See [Scanning files and folders](../../bindings/node/README.md#scanning-files-and-folders).

### Errors

See [Errors](../../bindings/node/README.md#errors).

### Budgets, timeouts and cancellation

See [Budgets, timeouts and cancellation](../../bindings/node/README.md#budgets-timeouts-and-cancellation).

### Threads and the thread pool

See [Threads and the thread pool](../../bindings/node/README.md#threads-and-the-thread-pool).

### Scanning content that other people write

See [Scanning content that other people write](../../bindings/node/README.md#scanning-content-that-other-people-write).

### Logging findings safely

See [Logging findings safely](../../bindings/node/README.md#logging-findings-safely).

### Bundlers, Next.js and serverless

See [Bundlers, Next.js and serverless](../../bindings/node/README.md#bundlers-nextjs-and-serverless).

### Troubleshooting

See [Troubleshooting](../../bindings/node/README.md#troubleshooting).
