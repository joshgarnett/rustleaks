"""Exceptions raised by the rustleaks package.

No exception holds scanned bytes, findings or the text given to
``scan_text``. A ``ConfigError`` message can quote configuration text. The
traceback of a scan error holds frames whose local variables hold the
input.
"""

from __future__ import annotations

from typing import Literal, TypeAlias

from ._types import Usage

__all__ = [
    "BudgetExceededError",
    "BudgetName",
    "ClosedError",
    "ConfigError",
    "ConfigErrorKind",
    "Error",
    "IncompleteScanError",
    "InputTooLargeError",
    "LibraryError",
    "LibraryKind",
    "ScanCancelledError",
    "ScanTimeoutError",
    "Termination",
    "TextEncodingError",
]

# The values of IncompleteScanError.termination.
Termination: TypeAlias = Literal["cancelled", "timeout", "budget", "other"]
# The values of IncompleteScanError.budget: the Budget field that ran out.
BudgetName: TypeAlias = Literal[
    "decoded_bytes",
    "work_units",
    "finding_records",
    "finding_payload_bytes",
    "collected_spans",
    "normalization_bytes",
]


def _rebuild(cls: type[Error], message: str) -> Error:
    error = cls.__new__(cls)
    BaseException.__init__(error, message)
    return error


class Error(Exception):
    """The base class of every rustleaks error.

    A status that this version of the package does not name raises
    ``Error`` itself. Wrong argument types raise ``TypeError`` and values
    out of range raise ``ValueError``; those are not ``Error``.
    """

    def __reduce__(self) -> tuple[object, ...]:
        # The subclasses take more arguments than the message, so rebuild
        # them from the message and their attributes.
        message = self.args[0] if self.args else ""
        return (_rebuild, (type(self), message), self.__dict__)


# The values of LibraryError.kind.
LibraryKind: TypeAlias = Literal["load", "version", "engine", "panic"]
# The values of ConfigError.kind.
ConfigErrorKind: TypeAlias = Literal["config", "rule_selection"]


class LibraryError(Error):
    """The native library cannot be used, or failed inside.

    The first engine or token loads the library, so a ``"load"`` or
    ``"version"`` error comes from ``Engine()`` or ``CancelToken()``, and
    the next one tries to load the library again. Its message names the
    library path and the platform. Reinstall the package with the
    interpreter that runs the program; see "Install problems" in the guide.

    ``kind`` is ``"load"`` when the library is missing, cannot load or lacks
    an export, ``"version"`` when it has another ABI number or version,
    ``"engine"`` when it fails for a reason outside the configuration, such
    as a thread that cannot start, or rejects a call that the package made,
    and ``"panic"`` when it caught an internal error. After a ``"panic"``
    error the engine stays usable.
    """

    kind: LibraryKind

    def __init__(self, message: str, kind: LibraryKind = "load") -> None:
        super().__init__(message)
        self.kind = kind


class ConfigError(Error):
    """The configuration, the baseline or the rule selection is not valid.

    ``kind`` is ``"config"`` for a configuration or a ``baseline`` that
    does not load and ``"rule_selection"`` for a rule ID that the
    configuration does not have. The message is the full message of the
    library and can quote configuration text. For a baseline it gives the
    line and column of the error and quotes nothing of the report.
    """

    kind: ConfigErrorKind

    def __init__(self, message: str, kind: ConfigErrorKind) -> None:
        super().__init__(message)
        self.kind = kind


class InputTooLargeError(Error):
    """The input is longer than the engine's input limit.

    ``size`` is the input length in bytes, or for ``scan_text`` the length
    that was known when the check failed. ``limit`` is the limit in bytes.
    """

    size: int
    limit: int

    def __init__(self, message: str, size: int, limit: int) -> None:
        super().__init__(message)
        self.size = size
        self.limit = limit


class ClosedError(Error):
    """The engine is closed, or was created before this process forked.

    ``with`` on a closed engine raises it too.
    """


class TextEncodingError(Error):
    """Text cannot be encoded as UTF-8: the text given to ``scan_text`` or
    ``redact_text``, a scan ``path``, a ``config`` string, a rule ID, an
    ignore file or a ``baseline`` string.

    ``position`` is the index of the first character that cannot be encoded,
    such as a lone surrogate. ``field`` names the argument that holds the
    text: ``"text"``, ``"path"``, ``"config"``, ``"rules[N]"`` for the rule
    ID at index N, ``"ignore_files[N]"`` for the ignore file at index N, or
    ``"baseline"``. The exception does not hold the text.
    """

    position: int
    field: str

    def __init__(self, message: str, position: int, field: str) -> None:
        super().__init__(message)
        self.position = position
        self.field = field


class IncompleteScanError(Error):
    """The scan stopped before it finished, so it has no full result.

    ``termination`` says why: ``"cancelled"``, ``"timeout"``, ``"budget"``,
    or ``"other"`` for a reason this version does not name. For a budget,
    ``budget`` names it and ``limit``, ``consumed`` and ``requested`` give
    the limit, the amount used and the amount asked for; otherwise they are
    ``None``. ``usage`` is what the scan used before it stopped.
    """

    termination: Termination
    budget: BudgetName | None
    limit: int | None
    consumed: int | None
    requested: int | None
    usage: Usage

    def __init__(
        self,
        message: str,
        *,
        termination: Termination,
        usage: Usage,
        budget: BudgetName | None = None,
        limit: int | None = None,
        consumed: int | None = None,
        requested: int | None = None,
    ) -> None:
        super().__init__(message)
        self.termination = termination
        self.usage = usage
        self.budget = budget
        self.limit = limit
        self.consumed = consumed
        self.requested = requested


class ScanCancelledError(IncompleteScanError):
    """The scan's ``CancelToken`` was cancelled."""


class ScanTimeoutError(IncompleteScanError):
    """The scan's timeout passed before a worker was free or the scan ended."""


class BudgetExceededError(IncompleteScanError):
    """A budget ran out. ``budget``, ``limit``, ``consumed`` and
    ``requested`` describe it."""
