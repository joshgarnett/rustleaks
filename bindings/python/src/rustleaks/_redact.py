"""The redaction helper: masks the secrets of findings in scanned text."""

from __future__ import annotations

from collections.abc import Iterable
from typing import overload

from ._engine import _check_int, _encode_text
from ._types import Finding, RequiredFinding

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
    scan. The secrets of their ``required`` findings are masked too, with
    the same rules. Each secret is masked where it is, not by its value:

    - A finding with a ``secret_range`` is masked in that range.
    - A finding without one, such as one in decoded text, is masked in the
      span that ``start_line``, ``start_column``, ``end_line`` and
      ``end_column`` give, which for decoded text is the encoded value.
      When that span is not in the text, its whole lines are masked, from
      ``start_line`` through ``end_line``, without the line break at the
      end.
    - A finding of a rule that matches only a path, at line 0, masks
      nothing.

    Ranges are cut to the text and widened to whole UTF-8 characters.
    Ranges that overlap or touch are merged, and each merged range is
    replaced once. At 100, the default, it becomes ``REDACTED``. Below 100
    it becomes the start of its first secret and ``...``: at most that
    secret's length times (100 - ``percent``) percent, rounded half to
    even, cut back to a whole character and to the start of the next secret
    in the range, so no part of a later secret is shown. A merged range with
    a finding that has no ``secret_range`` becomes ``REDACTED`` at any
    percent. Use 100 to hide every secret completely. The match of a finding
    can hold more of a credential than its secret; this masks the secret, as
    the ``redaction`` option does.

    Bytes-like text gives ``bytes``. A ``str`` is encoded as strict UTF-8,
    as ``scan_text`` encodes it, and the result is decoded as UTF-8. Raises
    ``TypeError`` for text of another type or a ``percent`` that is not an
    ``int``, ``ValueError`` for a ``percent`` outside 1 to 100, and
    ``TextEncodingError`` for a ``str`` that UTF-8 cannot encode, such as
    one with a lone surrogate.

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
    percent = _check_int("percent", percent, 1, 100)
    if isinstance(text, str):
        data = _encode_text("text", text)
        # Masks keep whole characters, so valid UTF-8 stays valid.
        return _redact(data, findings, percent).decode("utf-8", errors="replace")
    if not isinstance(text, (bytes, bytearray, memoryview)):
        raise TypeError(f"text must be bytes or str, not {type(text).__name__}")
    return _redact(bytes(text), findings, percent)


def _retained(size: int, percent: int) -> int:
    # Python's round rounds half to even, as the redaction option does.
    return round(float(size) * float(100 - percent) / 100)


def _continuation(byte: int) -> bool:
    return byte & 0xC0 == 0x80


def _positions(findings: Iterable[Finding]) -> Iterable[Finding | RequiredFinding]:
    # Each finding, then its required findings, as core masks them.
    for finding in findings:
        yield finding
        yield from finding.required


def _redact(data: bytes, findings: Iterable[Finding], percent: int) -> bytes:
    size = len(data)
    newlines: list[int] = []
    index = data.find(b"\n")
    while index >= 0:
        newlines.append(index)
        index = data.find(b"\n", index + 1)

    def line_start(line: int) -> int | None:
        # Where line starts, counted as columns are: 0 for line 1, else the
        # line break before it.
        if line < 1 or line - 2 >= len(newlines):
            return None
        return 0 if line == 1 else newlines[line - 2]

    def whole_characters(start: int, end: int) -> tuple[int, int]:
        for _ in range(3):
            if start == 0 or not _continuation(data[start]):
                break
            start -= 1
        for _ in range(3):
            if end >= size or not _continuation(data[end]):
                break
            end += 1
        return start, end

    def location_span(finding: Finding | RequiredFinding) -> tuple[int, int] | None:
        base = line_start(finding.start_line)
        if base is None or finding.start_column < 1:
            return None
        start, end = base + finding.start_column - 1, size
        if finding.end_column != 0:
            # An end column of 0 means that the span crosses the last line
            # break, so it runs to the end of the text.
            base = line_start(finding.end_line)
            if base is None:
                return None
            end = min(base + finding.end_column, size)
        return whole_characters(start, end) if start < end else None

    def whole_lines(finding: Finding | RequiredFinding) -> tuple[int, int] | None:
        if finding.start_line < 1 or finding.start_line - 2 >= len(newlines):
            return None
        start = 0 if finding.start_line == 1 else newlines[finding.start_line - 2] + 1
        end = size
        last = max(finding.end_line, finding.start_line) - 1
        if last < len(newlines):
            end = newlines[last]
            if end > start and data[end - 1] == 0x0D:
                end -= 1
        return (start, end) if start < end else None

    # Each span is (start, end, kept bytes, exact).
    spans: list[tuple[int, int, int, bool]] = []
    for finding in _positions(findings):
        secret = finding.secret_range
        if secret is not None:
            start, end = min(max(secret.start, 0), size), min(max(secret.stop, 0), size)
            if start >= end:
                continue
            start, end = whole_characters(start, end)
            keep = 0
            if percent < 100:
                keep = _retained(end - start, percent)
                while 0 < keep < end - start and _continuation(data[start + keep]):
                    keep -= 1
            spans.append((start, end, keep, True))
            continue
        if finding.start_line == 0 and finding.start_column == 0:
            continue
        span = location_span(finding) or whole_lines(finding)
        if span is not None:
            spans.append((span[0], span[1], 0, False))
    spans.sort(key=lambda span: (span[0], span[1]))
    out = bytearray()
    offset = 0
    index = 0
    while index < len(spans):
        start, end, keep, exact = spans[index]
        shown, full = start + keep, percent == 100 or not exact
        index += 1
        while index < len(spans) and spans[index][0] <= end:
            # Nothing of a later secret is shown.
            shown = min(shown, spans[index][0])
            end = max(end, spans[index][1])
            full = full or not spans[index][3]
            index += 1
        out += data[offset:start]
        out += b"REDACTED" if full else data[start:shown] + b"..."
        offset = end
    out += data[offset:]
    return bytes(out)
