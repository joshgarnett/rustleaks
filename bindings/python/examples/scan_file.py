"""Scans one file, or standard input, with every built-in rule.

Usage: python scan_file.py PATH
       python scan_file.py - < PATH

It prints one line for each finding, without the secret, and exits with 1
when it finds a secret, 0 when it finds none and 2 when it cannot scan.
"""

from __future__ import annotations

import os
import sys

import rustleaks


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    (path,) = argv
    try:
        if path == "-":
            data = sys.stdin.buffer.read()
            name = None
        else:
            with open(path, "rb") as file:
                data = file.read()
            # A file name that is not valid UTF-8 cannot be passed as it is.
            name = os.fsencode(path).decode("utf-8", "replace")
    except OSError as error:
        print(f"cannot read {path}: {error.strerror}", file=sys.stderr)
        return 2
    with rustleaks.Engine() as engine:
        try:
            findings = engine.scan(data, path=name)
        except rustleaks.InputTooLargeError as error:
            print(f"{path} has {error.size} bytes, more than {error.limit}", file=sys.stderr)
            return 2
    for finding in findings:
        # The repr of a finding leaves out the secret; these fields do too.
        print(f"{path}:{finding.start_line}:{finding.start_column}: {finding.rule_id}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
