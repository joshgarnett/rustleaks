"""The redaction helper: masks the secrets of findings in scanned text."""

from __future__ import annotations

from collections.abc import Iterable
from typing import overload

from ._engine import _check_int, _encode_text
from ._types import Finding

__all__ = ["redact_text"]


@overload
def redact_text(text: str, findings: Iterable[Finding], percent: int = 100) -> str: ...


@overload
def redact_text(
    text: bytes | bytearray | memoryview, findings: Iterable[Finding], percent: int = 100
) -> bytes: ...


def redact_text(
    text: bytes | bytearray | memoryview | str, findings: Iterable[Finding], percent: int = 100
) -> bytes | str:
    """Returns ``text`` with the secret of each finding masked, for text that
    you log or store after a scan. Pass the text and the findings of one
    scan.

    For a finding with a ``secret_range``, that range is masked. A finding
    without one, such as one in decoded text, has its whole lines masked,
    from ``start_line`` through ``end_line``, without the line break at the
    end, because its secret is not in the text as written. A finding of a
    rule that matches only a path masks nothing. Ranges outside the text
    are cut to it. Ranges that overlap or touch are merged, and each merged
    range is replaced as the ``redaction`` option replaces a secret: at 100,
    the default, with ``REDACTED``, below 100 with its first bytes and
    ``...``. The match of a finding can hold more of a credential than its
    secret; this masks the secret, as ``redaction`` does.

    Bytes-like text gives ``bytes``. A ``str`` is encoded as strict UTF-8,
    as ``scan_text`` encodes it, and the result is decoded with invalid
    bytes replaced by U+FFFD, because a partial mask can end inside a
    character. Raises ``TypeError`` for text of another type or a
    ``percent`` that is not an ``int``, ``ValueError`` for a ``percent``
    outside 0 to 100, and ``TextEncodingError`` for a ``str`` that UTF-8
    cannot encode, such as one with a lone surrogate.

    >>> import rustleaks
    >>> config = '''
    ... [[rules]]
    ... id = "example-marker"
    ... regex = 'MARK-([A-Z]{4})'
    ... secretGroup = 1
    ... keywords = ["mark-"]
    ... '''
    >>> text = "name = MARK-ABCD\\n"
    >>> with rustleaks.Engine(config=config) as engine:
    ...     findings = engine.scan_text(text).findings
    >>> rustleaks.redact_text(text, findings)
    'name = MARK-REDACTED\\n'
    >>> rustleaks.redact_text(text.encode(), findings, percent=50)
    b'name = MARK-AB...\\n'
    """
    percent = _check_int("percent", percent, 0, 100)
    if isinstance(text, str):
        data = _encode_text("text", text)
        return _redact(data, findings, percent).decode("utf-8", errors="replace")
    if not isinstance(text, (bytes, bytearray, memoryview)):
        raise TypeError(f"text must be bytes or str, not {type(text).__name__}")
    return _redact(bytes(text), findings, percent)


def _redact(data: bytes, findings: Iterable[Finding], percent: int) -> bytes:
    newlines: list[int] | None = None

    def lines(start: int, end: int) -> tuple[int, int] | None:
        # The span of lines start through end, counted from 1, without the
        # last line break.
        nonlocal newlines
        if start < 1:
            return None
        if newlines is None:
            newlines = []
            index = data.find(b"\n")
            while index >= 0:
                newlines.append(index)
                index = data.find(b"\n", index + 1)
        first, last = start - 1, max(end, start) - 1
        begin = 0
        if first > 0:
            if first - 1 >= len(newlines):
                return None
            begin = newlines[first - 1] + 1
        stop = newlines[last] if last < len(newlines) else len(data)
        return (begin, stop) if begin < stop else None

    size = len(data)
    spans: list[tuple[int, int]] = []
    for finding in findings:
        secret = finding.secret_range
        if secret is not None:
            spans.append((min(max(secret.start, 0), size), min(max(secret.stop, 0), size)))
        else:
            span = lines(finding.start_line, finding.end_line)
            if span is not None:
                spans.append(span)
    spans = sorted(span for span in spans if span[0] < span[1])
    out = bytearray()
    offset = 0
    index = 0
    while index < len(spans):
        start, end = spans[index]
        index += 1
        while index < len(spans) and spans[index][0] <= end:
            end = max(end, spans[index][1])
            index += 1
        out += data[offset:start]
        if percent == 100:
            out += b"REDACTED"
        else:
            # Python's round rounds half to even, as the redaction option
            # does.
            kept = round(float(end - start) * float(100 - percent) / 100)
            out += data[start : start + kept] + b"..."
        offset = end
    out += data[offset:]
    return bytes(out)
