# Using Rustleaks from Python

The Python package `rustleaks` scans bytes and text for secrets inside a
Python program, with the same engine and built-in rules as the `rustleaks`
command.

Its user guide is the package README,
[`bindings/python/README.md`](../../bindings/python/README.md). The same file
is the package page on [PyPI](https://pypi.org/project/rustleaks/). It covers
the requirements, installation, scanning, files and folders, rules, options
and defaults, offsets, findings, errors, budgets, threads and asyncio, fork,
safe logging, examples, common mistakes, install problems and licenses.

To build the package from a checkout of this repository, see [Building the
packages](../dev/testing.md#building-the-packages).

## Install problems

See [Install problems](../../bindings/python/README.md#install-problems) in
the package README.
