"""Scans files from asyncio code.

Usage: python async_scan.py PATH...

Detection is synchronous, so each scan runs on a thread with
asyncio.to_thread. Cancelling an asyncio task does not stop its thread, so
each scan gets a CancelToken that is cancelled with the task. The whole run
has a deadline. It exits with 1 when it finds a secret, 0 when it finds
none and 2 when a file could not be scanned or the deadline passed.
"""

from __future__ import annotations

import asyncio
import os
import sys

import rustleaks

# Seconds for the whole run.
DEADLINE = 60


async def scan(
    engine: rustleaks.Engine, data: bytes, path: str | None = None
) -> list[rustleaks.Finding]:
    """Scans on a thread. Cancelling the task also cancels the scan."""
    token = rustleaks.CancelToken()
    try:
        return await asyncio.to_thread(engine.scan, data, path=path, cancel=token)
    except asyncio.CancelledError:
        token.cancel()
        raise


async def scan_file(engine: rustleaks.Engine, path: str) -> list[rustleaks.Finding]:
    def read() -> bytes:
        with open(path, "rb") as file:
            return file.read()

    data = await asyncio.to_thread(read)
    # A file name that is not valid UTF-8 cannot be passed as it is.
    return await scan(engine, data, os.fsencode(path).decode("utf-8", "replace"))


async def run(paths: list[str]) -> int:
    status = 0
    with rustleaks.Engine() as engine:
        try:
            async with asyncio.timeout(DEADLINE):
                results = await asyncio.gather(
                    *(scan_file(engine, path) for path in paths), return_exceptions=True
                )
        except TimeoutError:
            # The tasks were cancelled, and with them their scans. Leaving
            # the with block waits for the scans to return.
            print(f"the deadline of {DEADLINE} seconds passed", file=sys.stderr)
            return 2
    for path, result in zip(paths, results):
        if isinstance(result, BaseException):
            print(f"{path}: not scanned: {result}", file=sys.stderr)
            status = 2
            continue
        for finding in result:
            print(f"{path}:{finding.start_line}:{finding.start_column}: {finding.rule_id}")
        if result and status == 0:
            status = 1
    return status


def main(argv: list[str]) -> int:
    if not argv or any(arg.startswith("-") for arg in argv):
        print(__doc__, file=sys.stderr)
        return 2
    return asyncio.run(run(argv))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
