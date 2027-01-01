"""Logs findings without their secrets.

Usage: python safe_logging.py PATH

Findings hold the secret in ``secret``, ``match`` and ``line``. This
program logs only the rule and the place, and scans with
``redaction=100``, so that even ``secret`` and ``line`` hold ``REDACTED``
in place of every secret that the scan reports, and ``match`` in place of
the finding's own secret. It exits with 1 when it finds a secret, 0 when it
finds none and 2 when it cannot scan.
"""

from __future__ import annotations

import logging
import os
import sys

import rustleaks

log = logging.getLogger("secret-scan")


def describe(finding: rustleaks.Finding, name: str) -> dict[str, object]:
    """The fields of a finding that are safe to log, with ``name`` for the
    path. Do not use dataclasses.asdict: it copies the secret."""
    return {
        "rule": finding.rule_id,
        "path": name,
        "line": finding.start_line,
        "column": finding.start_column,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    logging.basicConfig(
        level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout, force=True
    )
    (path,) = argv
    try:
        with open(path, "rb") as file:
            data = file.read()
    except OSError as error:
        log.error("cannot read %s: %s", path, error.strerror)
        return 2
    # Scan with the bytes of the file name, so that path rules see it
    # exactly, also when it is not valid UTF-8. Decode it only for the log.
    raw_path = os.fsencode(path)
    name = raw_path.decode("utf-8", "replace")
    with rustleaks.Engine(redaction=100) as engine:
        try:
            findings = engine.scan(data, path=raw_path).findings
        except rustleaks.Error as error:
            # The message never holds scanned bytes. Do not send the error
            # to a reporter that records the local variables of its
            # traceback: those hold the input.
            log.error("scan of %s failed: %s", path, error)
            return 2
    for finding in findings:
        # The repr of a finding leaves out secret, match and line, so
        # logging the finding itself is safe too.
        log.warning("secret found: %s", describe(finding, name))
    if not findings:
        log.info("no secrets in %s", path)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
