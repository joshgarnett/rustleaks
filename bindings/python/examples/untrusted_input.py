"""Scans content that other people write, such as uploads or messages.

Usage: python untrusted_input.py PATH
       python untrusted_input.py - < PATH

Anyone who writes the content can hide a secret with a rustleaks:allow
comment, so allow comments are off. The program reads at most one byte
more than the input limit, so a huge input is never held in memory. The
timeout bounds how long a scan takes. The budget bounds the finding
records and the total length of their text, so input full of
secret-shaped text cannot make a huge result. A scan that stops is never
treated as clean.

It exits with 1 when it finds a secret, 0 when the whole input was scanned
and holds none, 2 when it cannot read the input or the input is too long,
and 3 when the scan stopped early.
"""

from __future__ import annotations

import sys

import rustleaks

# Seconds for one scan, including the wait for a free worker.
TIMEOUT = 5

# Limits for one scan. Fields left as None keep the library defaults.
BUDGET = rustleaks.Budget(
    # Stop a scan that would report too much. These limits do not bound time.
    finding_records=1_000,
    finding_payload_bytes=1_000_000,
)

# The longest input to accept, in bytes.
MAX_INPUT_BYTES = 1_000_000


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    (path,) = argv
    try:
        if path == "-":
            data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        else:
            with open(path, "rb") as file:
                data = file.read(MAX_INPUT_BYTES + 1)
    except OSError as error:
        print(f"cannot read {path}: {error.strerror}", file=sys.stderr)
        return 2
    with rustleaks.Engine(
        allow_comments=False,
        budget=BUDGET,
        max_input_bytes=MAX_INPUT_BYTES,
    ) as engine:
        try:
            result = engine.scan(data, timeout=TIMEOUT)
        except rustleaks.InputTooLargeError as error:
            print(f"rejected: the input is longer than {error.limit} bytes", file=sys.stderr)
            return 2
        except rustleaks.BudgetExceededError as error:
            print(f"incomplete: the {error.budget} budget ran out", file=sys.stderr)
            return 3
        except rustleaks.IncompleteScanError as error:
            # ScanTimeoutError, or ScanCancelledError with a CancelToken.
            print(f"incomplete: {error.termination}", file=sys.stderr)
            return 3
    for finding in result.findings:
        print(f"line {finding.start_line}: {finding.rule_id}")
    # What the scan used, in the units of the budget, to tune the limits.
    print(f"finding records used: {result.usage.finding_records}", file=sys.stderr)
    return 1 if result.findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
