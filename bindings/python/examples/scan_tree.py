"""Scans every file in a folder and its subfolders on a thread pool.

Usage: python scan_tree.py FOLDER

It skips .git folders and does not follow links to folders. Each file gets
a timeout. It prints one line for each finding, without the secret, and
one line on standard error for each file that it cannot scan. It exits
with 2 when a file could not be scanned, else 1 when it finds a secret,
else 0.
"""

from __future__ import annotations

import concurrent.futures
import os
import sys

import rustleaks

# Seconds for each file, including the wait for a free worker.
TIMEOUT = 30


def files(folder: str) -> list[str]:
    paths = []
    for parent, folders, names in os.walk(folder):
        folders[:] = sorted(name for name in folders if name != ".git")
        paths.extend(os.path.join(parent, name) for name in sorted(names))
    return paths


def scan_file(engine: rustleaks.Engine, path: str) -> list[rustleaks.Finding]:
    with open(path, "rb") as file:
        size = os.fstat(file.fileno()).st_size
        if size > engine.max_input_bytes:
            # Reading it would only end in InputTooLargeError. Raise the
            # engine's max_input_bytes, or scan it with the rustleaks
            # command, which reads large files in parts.
            raise ValueError(f"{size} bytes is more than the limit of {engine.max_input_bytes}")
        data = file.read()
    # A file name that is not valid UTF-8 cannot be passed as it is.
    name = os.fsencode(path).decode("utf-8", "replace")
    return engine.scan(data, path=name, timeout=TIMEOUT)


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not os.path.isdir(argv[0]):
        print(__doc__, file=sys.stderr)
        return 2
    paths = files(argv[0])
    found = failed = 0
    with rustleaks.Engine() as engine:
        # More threads than workers would only wait for a worker.
        with concurrent.futures.ThreadPoolExecutor(max_workers=engine.workers) as pool:
            futures = {pool.submit(scan_file, engine, path): path for path in paths}
            for future in concurrent.futures.as_completed(futures):
                path = futures[future]
                try:
                    findings = future.result()
                except (OSError, ValueError, rustleaks.Error) as error:
                    # rustleaks errors never hold the scanned bytes.
                    print(f"{path}: not scanned: {error}", file=sys.stderr)
                    failed += 1
                    continue
                for finding in findings:
                    print(f"{path}:{finding.start_line}:{finding.start_column}: {finding.rule_id}")
                found += len(findings)
    print(f"{len(paths)} files, {found} findings, {failed} not scanned", file=sys.stderr)
    if failed:
        return 2
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
