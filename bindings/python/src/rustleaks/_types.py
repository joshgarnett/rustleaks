"""Values that the rustleaks package returns or takes: scan results,
findings, rules, budgets and usage."""

from __future__ import annotations

import dataclasses
from typing import NoReturn

__all__ = ["UNLIMITED", "Budget", "Finding", "RequiredFinding", "Rule", "ScanResult", "Usage"]

#: A budget or input limit with this value is off. It is 2**64 - 1.
UNLIMITED: int = 2**64 - 1


@dataclasses.dataclass(frozen=True, slots=True)
class Rule:
    """A rule of an engine that can report findings, as ``Engine.rules``
    lists it.

    ``id`` is the rule ID, the value of ``Finding.rule_id`` and of the
    ``rules`` option of ``Engine``. ``description`` is the rule's
    description, or an empty string. ``tags`` are the rule's tags.
    ``keywords`` are the rule's keywords: the rule is tried only on input
    that holds one of them, ignoring case, and on every input when it has
    none.
    """

    id: str
    description: str
    tags: tuple[str, ...]
    keywords: tuple[str, ...]


@dataclasses.dataclass(frozen=True, slots=True)
class RequiredFinding:
    """A required finding of a ``Finding``: a match of a rule that the
    finding's rule needs through ``[[rules.required]]``.

    Its fields mean what the fields of the same names mean in ``Finding``.
    ``secret``, ``match`` and ``line`` are bytes, and ``repr`` and ``str``
    leave them out. The secret of a required finding can be a real secret,
    such as the AWS secret access key that
    ``rustleaks.association.aws-session-token`` needs. With the
    ``redaction`` option, its secret is masked in all three, as the secret
    of a finding is.

    Required findings cannot be pickled, because they hold secrets.
    """

    rule_id: str
    secret: bytes = dataclasses.field(repr=False)
    match: bytes = dataclasses.field(repr=False)
    line: bytes = dataclasses.field(repr=False)
    start_line: int
    end_line: int
    start_column: int
    end_column: int
    last_line: int
    last_column: int
    secret_range: range | None
    match_range: range | None

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("cannot pickle a rustleaks RequiredFinding, because it holds a secret")

    def __copy__(self) -> RequiredFinding:
        return self

    def __deepcopy__(self, memo: object) -> RequiredFinding:
        return self


@dataclasses.dataclass(frozen=True, slots=True)
class Finding:
    """One finding.

    ``rule_id``, ``description`` and ``tags`` come from the rule that
    matched. A finding in decoded text also has a ``decoded:NAME`` tag for
    each decoder, such as ``decoded:base64``, and a ``decode-depth:N`` tag.

    ``secret``, ``match`` and ``line`` are bytes: the secret, the text that
    the rule matched, and the line that holds the match. ``repr`` and
    ``str`` leave them out. With the ``redaction`` option, part or all of
    the secret is replaced in all three. On every line after the first,
    ``line`` starts with the line break that ends the line before it.

    ``start_line``, ``end_line``, ``start_column`` and ``end_column`` follow
    the rules of the ``rustleaks`` reports: lines count from 1, and columns
    count bytes from 1, plus 1 on every line after the first. A finding of a
    rule with only a path pattern has line and column 0. ``last_line`` and
    ``last_column`` give the line and column of the last byte of the
    match. They equal ``end_line`` and ``end_column``, except for a match
    that crosses the last line break of the input: the reports give it the
    start line as its end line and 0 as its end column.

    ``secret_range`` and ``match_range`` are ranges of byte offsets into the
    input, or ``None`` when no exact range exists, as for decoded text. Use
    them, not the columns, to find the secret in the input.

    ``entropy`` is the Shannon entropy of the secret.
    ``path`` is the path given to the scan, or ``None``: a ``str`` for a
    ``str`` or ``os.PathLike[str]`` path, and ``bytes`` for a ``bytes`` or
    ``os.PathLike[bytes]`` path.

    ``fingerprint`` is the fingerprint that the ``rustleaks`` command
    reports and that ignore files name: the path, the rule ID and the start
    line joined with ``:``, such as ``"app/.env:aws-access-token:3"``, or
    ``":aws-access-token:3"`` without a path. On Windows each ``\\`` of
    the path is ``/``. It is ``bytes`` for a ``bytes`` path and ``str``
    otherwise. It holds no secret.

    ``required`` holds the required findings, in order, of a rule with
    ``[[rules.required]]``, and is empty for other rules. They can hold
    secrets too; ``redact_text`` masks their secret ranges.

    Findings cannot be pickled, because they hold secrets.
    """

    rule_id: str
    description: str
    tags: tuple[str, ...]
    secret: bytes = dataclasses.field(repr=False)
    match: bytes = dataclasses.field(repr=False)
    line: bytes = dataclasses.field(repr=False)
    start_line: int
    end_line: int
    start_column: int
    end_column: int
    last_line: int
    last_column: int
    secret_range: range | None
    match_range: range | None
    entropy: float
    path: str | bytes | None
    fingerprint: str | bytes
    required: tuple[RequiredFinding, ...] = ()

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("cannot pickle a rustleaks Finding, because it holds a secret")

    def __copy__(self) -> Finding:
        return self

    def __deepcopy__(self, memo: object) -> Finding:
        return self


def _check_limit(name: str, value: object) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int or None, not {type(value).__name__}")
    if not 0 <= value <= UNLIMITED:
        raise ValueError(f"{name} must be from 0 to rustleaks.UNLIMITED")


@dataclasses.dataclass(frozen=True, slots=True)
class Budget:
    """Limits for one scan.

    Each field is a number from 0 to ``UNLIMITED``, ``UNLIMITED`` to turn
    that limit off, or ``None`` to keep the value that applies already: the
    engine's value for a scan, or the library default for an engine. The
    library default is 100,000 finding records and no other limit. A scan
    that reaches a limit raises ``BudgetExceededError`` and returns no
    findings.

    ``decoded_bytes``
        Bytes produced by decoding, with ``decode_depth`` above 0.
    ``work_units``
        An internal count of detection steps. It has no fixed time cost,
        and the count for the same input can change between releases.
    ``finding_records``
        Finding records. The engine counts a record before its last
        filters, so a scan can stop at this limit with fewer findings.
    ``finding_payload_bytes``
        The total length of the text of every finding record, such as its
        secret, match, line, rule ID and path. A line that several findings
        share counts once for each finding. It is not a memory limit.
    ``collected_spans``
        Candidate matches. Any limit here, even a large one, turns off the
        literal-anchored search that the engine uses for some rules with
        keywords, so those rules search more of the input and scans can
        take longer.
    ``normalization_bytes``
        Bytes produced by text normalization.

    For content that other people write, set a budget or a ``timeout``, so
    that one input cannot hold a worker for long.
    """

    decoded_bytes: int | None = None
    work_units: int | None = None
    finding_records: int | None = None
    finding_payload_bytes: int | None = None
    collected_spans: int | None = None
    normalization_bytes: int | None = None

    def __post_init__(self) -> None:
        for field in dataclasses.fields(self):
            _check_limit(f"Budget.{field.name}", getattr(self, field.name))


@dataclasses.dataclass(frozen=True, slots=True)
class Usage:
    """What a scan used, in the units of the matching ``Budget`` fields.

    ``ScanResult.usage`` holds it for a scan that finished, and
    ``IncompleteScanError.usage`` for a scan that stopped early.
    """

    decoded_bytes: int = 0
    work_units: int = 0
    finding_records: int = 0
    finding_payload_bytes: int = 0
    collected_spans: int = 0
    normalization_bytes: int = 0


@dataclasses.dataclass(frozen=True, slots=True)
class ScanResult:
    """What ``Engine.scan`` and ``Engine.scan_text`` return for a scan that
    finished.

    ``findings`` is a tuple of the findings in report order, empty when the
    scan found nothing. ``usage`` is what the scan used. A scan that stops
    early raises an ``IncompleteScanError`` instead, so a ``ScanResult``
    never holds partial findings.

    A result cannot be pickled, because its findings hold secrets. A result
    has no truth value: ``bool(result)`` and ``if result:`` raise
    ``TypeError``, because a result is never empty. Test
    ``result.findings``.
    """

    findings: tuple[Finding, ...]
    usage: Usage

    def __bool__(self) -> NoReturn:
        raise TypeError(
            "a rustleaks ScanResult has no truth value; test result.findings, "
            "which is empty when the scan found nothing"
        )

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("cannot pickle a rustleaks ScanResult, because its findings hold secrets")

    def __copy__(self) -> ScanResult:
        return self

    def __deepcopy__(self, memo: object) -> ScanResult:
        return self
