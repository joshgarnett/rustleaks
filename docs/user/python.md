# Using Rustleaks from Python

The Python package `rustleaks` scans bytes and text for secrets inside a
Python program, with the same engine and built-in rules as the `rustleaks`
command.

Its user guide is the package README,
[`bindings/python/README.md`](../../bindings/python/README.md). The same file
is the package page on [PyPI](https://pypi.org/project/rustleaks/). It covers
the requirements, installation, scanning, files and folders, rules, options
and defaults, offsets, findings, errors, budgets, threads and asyncio, fork,
safe logging and masking secrets in scanned text, examples, common
mistakes, install problems and licenses.

To build the package from a checkout of this repository, see [Building the
packages](../dev/testing.md#building-the-packages).

## Sections of the package README

Published package pages link to the headings below, so keep them. Each one
points to the same section of the package README.

### Requirements

See [Requirements](../../bindings/python/README.md#requirements).

### Install

See [Install](../../bindings/python/README.md#install).

### Bytes, text and offsets

See [Bytes, text and offsets](../../bindings/python/README.md#bytes-text-and-offsets).

### Scanning files and folders

See [Scanning files and folders](../../bindings/python/README.md#scanning-files-and-folders).

### Errors

See [Errors](../../bindings/python/README.md#errors).

### Budgets, timeouts and cancellation

See [Budgets, timeouts and cancellation](../../bindings/python/README.md#budgets-timeouts-and-cancellation).

### Logging findings safely

See [Logging findings safely](../../bindings/python/README.md#logging-findings-safely).

### Install problems

See [Install problems](../../bindings/python/README.md#install-problems).
