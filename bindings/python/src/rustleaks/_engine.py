"""The engine and cancel token."""

from __future__ import annotations

import ctypes
import math
import os
import threading
import time
import weakref
from collections.abc import Callable, Iterable
from ctypes import POINTER, byref, c_int32, c_size_t, c_uint64, c_void_p
from typing import Any, Literal, NoReturn, TypeAlias

from . import _native
from ._errors import (
    BudgetExceededError,
    BudgetName,
    ClosedError,
    ConfigError,
    Error,
    IncompleteScanError,
    InputTooLargeError,
    LibraryError,
    ScanCancelledError,
    ScanTimeoutError,
    TextEncodingError,
)
from ._types import UNLIMITED, Budget, Finding, RequiredFinding, Rule, ScanResult, Usage

__all__ = ["Base64Mode", "CancelToken", "Engine", "builtin_rules_sha256"]

# The values of the base64_mode option.
Base64Mode: TypeAlias = Literal["compatible", "extended"]

_BASE64_MODES = {
    "compatible": _native.BASE64_COMPATIBLE,
    "extended": _native.BASE64_EXTENDED,
}

# Budget field, engine option key, scan override bit.
_BUDGET_FIELDS = (
    ("decoded_bytes", _native.OPTION_MAX_DECODED_BYTES, _native.SCAN_SET_MAX_DECODED_BYTES),
    ("work_units", _native.OPTION_MAX_WORK_UNITS, _native.SCAN_SET_MAX_WORK_UNITS),
    (
        "finding_records",
        _native.OPTION_MAX_FINDING_RECORDS,
        _native.SCAN_SET_MAX_FINDING_RECORDS,
    ),
    (
        "finding_payload_bytes",
        _native.OPTION_MAX_FINDING_PAYLOAD_BYTES,
        _native.SCAN_SET_MAX_FINDING_PAYLOAD_BYTES,
    ),
    (
        "collected_spans",
        _native.OPTION_MAX_COLLECTED_SPANS,
        _native.SCAN_SET_MAX_COLLECTED_SPANS,
    ),
    (
        "normalization_bytes",
        _native.OPTION_MAX_NORMALIZATION_BYTES,
        _native.SCAN_SET_MAX_NORMALIZATION_BYTES,
    ),
)

_BUDGET_NAMES: dict[int, BudgetName] = {
    _native.BUDGET_DECODED_BYTES: "decoded_bytes",
    _native.BUDGET_WORK_UNITS: "work_units",
    _native.BUDGET_FINDING_RECORDS: "finding_records",
    _native.BUDGET_FINDING_PAYLOAD_BYTES: "finding_payload_bytes",
    _native.BUDGET_COLLECTED_SPANS: "collected_spans",
    _native.BUDGET_NORMALIZATION_BYTES: "normalization_bytes",
}

# A scan that waits for a worker, and close while it waits for scans, poll:
# first after the shortest wait, then after twice as long each time, up to
# the longest. The waits use no Python lock, because an interrupt raised in
# the Python code of a lock or condition object can leave it held.
_SHORTEST_WAIT = 0.0005
_LONGEST_WAIT = 0.005

# The longest timeout that fits the library's nanosecond deadline. A longer
# one is the same as no deadline for any real scan, so it is cut to this.
_LONGEST_TIMEOUT = (2**64 - 1) / 1e9


def _no_pickle(value: object) -> NoReturn:
    raise TypeError(f"cannot pickle a rustleaks {type(value).__name__}")


def _no_copy(value: object) -> NoReturn:
    raise TypeError(f"cannot copy a rustleaks {type(value).__name__}")


def _check_int(name: str, value: object, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be from {minimum} to {maximum}")
    return int(value)


def _check_bool(name: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a bool, not {type(value).__name__}")
    return value


def _check_base64_mode(value: object) -> int:
    if not isinstance(value, str):
        raise TypeError(f"base64_mode must be a str, not {type(value).__name__}")
    mode = _BASE64_MODES.get(value)
    if mode is None:
        raise ValueError('base64_mode must be "compatible" or "extended"')
    return mode


def _check_budget(value: object) -> Budget:
    if not isinstance(value, Budget):
        raise TypeError(f"budget must be a rustleaks.Budget, not {type(value).__name__}")
    return value


def _check_timeout(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"timeout must be a number or None, not {type(value).__name__}")
    try:
        seconds = float(value)
    except OverflowError:
        # An int too large for a float. A negative one fails the check below.
        seconds = -1.0 if value < 0 else _LONGEST_TIMEOUT
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError("timeout must be a finite number of seconds, 0 or more")
    return min(seconds, _LONGEST_TIMEOUT)


def _encode_text(field: str, value: str) -> bytes:
    """Encodes the text of the argument ``field`` as strict UTF-8. The error
    does not chain the UnicodeEncodeError, which holds the text."""
    position = -1
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError as error:
        position = error.start
    raise TextEncodingError(
        f"{field} cannot be encoded as UTF-8: the character at index {position} "
        "is a lone surrogate",
        position,
        field,
    )


def _check_path(value: object) -> tuple[str | bytes | None, bytes]:
    """Returns the path that findings report and the bytes that the library
    gets. A ``str`` path is encoded as strict UTF-8; ``bytes`` pass
    unchanged."""
    if value is None:
        return None, b""
    path = os.fspath(value) if isinstance(value, os.PathLike) else value
    if isinstance(path, str):
        encoded = _encode_text("path", path)
    elif type(path) is bytes:
        encoded = path
    else:
        raise TypeError(
            f"path must be a str, bytes, os.PathLike or None, not {type(value).__name__}"
        )
    if not path:
        return None, b""
    if len(encoded) > _native.MAX_PATH_BYTES:
        raise ValueError(
            f"path is {len(encoded)} bytes, more than the limit of "
            f"{_native.MAX_PATH_BYTES} bytes"
        )
    return path, encoded


def _status_error(kind: int, message: str) -> Error:
    if kind == _native.ERROR_CONFIG:
        return ConfigError(message, "config")
    if kind == _native.ERROR_RULE_SELECTION:
        return ConfigError(message, "rule_selection")
    if kind == _native.ERROR_ABI_MISMATCH:
        return LibraryError(message, "version")
    if kind == _native.ERROR_ENGINE:
        return LibraryError(message, "engine")
    if kind == _native.ERROR_INVALID_ARGUMENT:
        # The package checks every argument first, so this is a bug in the
        # package or the library.
        return LibraryError(
            f"the library rejected an argument that this package checked: {message}", "engine"
        )
    if kind == _native.ERROR_PANIC:
        return LibraryError(message, "panic")
    if kind == _native.ERROR_CLOSED:
        # The library refuses an engine made in another process, such as the
        # parent of this forked child.
        return ClosedError(message)
    return Error(message)


def _take_error(library: ctypes.CDLL, status: int, error: ctypes._Pointer[_native.Error]) -> Error:
    """Reads the message of a native error. The caller frees the handle."""
    message = f"rustleaks error {status}"
    if error:
        pointer = c_void_p()
        length = c_size_t()
        if library.rustleaks_error_message(error, byref(pointer), byref(length)) == _native.OK:
            message = ctypes.string_at(pointer.value or 0, length.value).decode(
                "utf-8", "replace"
            )
        kind = c_int32()
        if library.rustleaks_error_kind(error, byref(kind)) == _native.OK:
            status = kind.value
    return _status_error(status, message)


def _check(status: int, what: str) -> None:
    if status != _native.OK:
        raise _status_error(status, f"rustleaks {what} failed with status {status}")


def builtin_rules_sha256() -> str:
    """Returns the SHA-256 of the built-in rules, as 64 lowercase hex
    characters.

    The value changes whenever the text of a built-in rule changes, including
    its regex, entropy, keywords and allowlists, and stays the same when only
    the engine changes. A program that uses the built-in rules, with no
    configuration or with ``[extend] useDefault = true``, can compare it with
    a value recorded in a test to notice when a new version changes them. The
    changelog lists those changes under Default rule changes.

    It loads the native library, as ``Engine`` does, and raises
    ``LibraryError`` when that fails.
    """
    library = _native.library()
    pointer = c_void_p()
    length = c_size_t()
    _check(
        library.rustleaks_builtin_rules_sha256(byref(pointer), byref(length)),
        "builtin_rules_sha256",
    )
    return ctypes.string_at(pointer.value or 0, length.value).decode("ascii")


class CancelToken:
    """Stops the scans that it is passed to.

    Pass it as ``cancel=`` to ``Engine.scan`` or ``Engine.scan_text``.
    ``cancel()`` can be called from any thread, before or during a scan. A
    cancelled token stays cancelled, and every scan that uses it raises
    ``ScanCancelledError``. One token can serve many scans.

    Cancellation is not immediate: the engine checks the token between
    steps, and one pattern search cannot be interrupted.
    """

    __slots__ = ("__weakref__", "_cancelled", "_handle", "_library")

    def __init__(self) -> None:
        self._handle = POINTER(_native.Cancel)()
        self._cancelled = False
        self._library = _native.library()
        _check(self._library.rustleaks_cancel_new(byref(self._handle)), "cancel_new")

    def cancel(self) -> None:
        """Cancels every scan that uses this token, now and later."""
        self._cancelled = True
        _check(self._library.rustleaks_cancel_set(self._handle), "cancel_set")

    @property
    def cancelled(self) -> bool:
        """Whether ``cancel()`` was called."""
        return self._cancelled

    def __repr__(self) -> str:
        state = "cancelled" if self._cancelled else "not cancelled"
        return f"<rustleaks.CancelToken {state}>"

    def __del__(self) -> None:
        # A scan holds a reference to its token, so no scan uses the handle
        # when the token is collected.
        handle = getattr(self, "_handle", None)
        if handle:
            self._handle = POINTER(_native.Cancel)()
            try:
                self._library.rustleaks_cancel_free(handle)
            except Exception:
                pass

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        _no_pickle(self)

    def __copy__(self) -> NoReturn:
        _no_copy(self)

    def __deepcopy__(self, memo: object) -> NoReturn:
        _no_copy(self)


_live_engines: weakref.WeakSet[Engine] = weakref.WeakSet()

# For the package's tests only: called with the engine after a scan holds a
# worker and has read the native handle, and before the native call, so a
# test can hold a scan in flight, cancel it after the checks in Python, or
# fork with the handle already read.
_test_hook_before_native: Callable[[Engine], None] | None = None

# For the package's tests only: called right after the native engine is
# made, before the engine reads its settings and registers for the at-fork
# hook, so a test can fork in that window.
_test_hook_after_engine_new: Callable[[], None] | None = None


class Engine:
    """A compiled set of rules that scans bytes for secrets.

    Every argument is a keyword argument, and ``None``, the default, keeps
    the library default given below.

    ``rules``
        A list of rule IDs to keep, such as ``["aws-access-token"]``. The
        default keeps every rule. An unknown ID raises ``ConfigError`` with
        ``kind == "rule_selection"``; an empty list raises ``ValueError``.
    ``config``
        A TOML configuration as ``str`` or UTF-8 ``bytes``. Its rules
        replace the built-in rules; with ``[extend] useDefault = true`` they
        are added to them. ``[extend] path`` raises ``ConfigError``, because
        the package reads no files. The default is the built-in rules.
    ``ignore_files``
        A list of ignore files, each as ``str`` or ``bytes`` in the
        ``.rustleaksignore`` and ``.gitleaksignore`` format, as the
        ``rustleaks`` command reads them. Every scan leaves out a finding
        whose ``fingerprint`` a line names. The files add up. As in the
        command, a line with other than 3 or 4 fields is kept as it is,
        and a line of 64 KiB or more ends its file. The package never
        scans commits, so an entry with a commit,
        ``commit:file:rule:line``, never matches. The package reads no
        files, so pass their contents. The default is none.
    ``baseline``
        A JSON report of the ``rustleaks`` command, or of Gitleaks, as
        ``str`` or ``bytes``. Every scan leaves out a finding equal to an
        entry of the report, as ``--baseline-path`` does. With a
        ``redaction`` above 0, for the engine or the scan, the match and
        the secret are not compared, as with ``--redact``. A report that
        does not parse raises ``ConfigError`` with ``kind == "config"``;
        its message gives the line and column and quotes nothing of the
        report. The default is none.
    ``workers``
        How many scans run at once, from 1 to 256. The default is one per
        CPU that the process may use, up to 12. Other scans wait for a free
        worker, in no fixed order, and the wait counts against their
        ``timeout``.
    ``max_input_bytes``
        The longest input in bytes, from 0 to ``UNLIMITED``. The default is
        10,000,000. A longer input raises ``InputTooLargeError``; it is
        never cut or skipped. ``UNLIMITED`` turns the limit off.
    ``budget``
        A ``Budget`` with limits for every scan. The default is 100,000
        finding records and no other limit.
    ``allow_comments``
        Whether a ``rustleaks:allow`` or ``gitleaks:allow`` comment on a
        line hides the findings on that line. The default is ``True``.
    ``decode_depth``
        How many levels of base64, hex, percent and Unicode escapes to
        decode, 0 or more. The default is 0, which does not decode. The
        ``rustleaks`` command decodes 5.
    ``base64_mode``
        ``"compatible"``, the default, or ``"extended"``, which also decodes
        padded URL-safe and unpadded standard base64 and keeps binary
        output. It matters only when ``decode_depth`` is above 0.
    ``redaction``
        The percent of each secret to hide, from 0 to 100. The default is
        0. It masks ``secret``, each copy of the secret in ``match``, and in
        ``line`` every secret that the scan reports on that line, as
        ``redact_text`` masks text. 100 replaces each secret with
        ``REDACTED``; lower values keep the start of each secret.

    ``scan`` and ``scan_text`` take ``budget``, ``allow_comments``,
    ``decode_depth``, ``base64_mode`` and ``redaction`` too, for one scan.

    For content that other people write, such as uploads or messages, set
    ``allow_comments=False``, because anyone who writes the content can
    hide a secret with an allow comment, and set a ``timeout`` or a
    ``Budget``, so one input cannot hold a worker for long.

    An engine can scan on many threads at once. Building an engine
    prepares rule matchers and indexes, so build it once and reuse it.
    Close it with ``close()`` or a ``with`` block. Wrong argument types
    raise ``TypeError`` and values out of range raise ``ValueError``.
    ``LibraryError`` means the native library cannot be loaded or used.
    """

    def __init__(
        self,
        *,
        rules: Iterable[str] | None = None,
        config: str | bytes | None = None,
        ignore_files: Iterable[str | bytes] | None = None,
        baseline: str | bytes | None = None,
        workers: int | None = None,
        max_input_bytes: int | None = None,
        budget: Budget | None = None,
        allow_comments: bool | None = None,
        decode_depth: int | None = None,
        base64_mode: Base64Mode | None = None,
        redaction: int | None = None,
    ) -> None:
        self._handle = POINTER(_native.Engine)()
        self._closed = True
        settings = _engine_settings(
            rules=rules,
            config=config,
            ignore_files=ignore_files,
            baseline=baseline,
            workers=workers,
            max_input_bytes=max_input_bytes,
            budget=budget,
            allow_comments=allow_comments,
            decode_depth=decode_depth,
            base64_mode=base64_mode,
            redaction=redaction,
        )
        library = _native.library()
        self._library = library
        options = POINTER(_native.Options)()
        error = POINTER(_native.Error)()
        try:
            _check(
                library.rustleaks_options_new(_native.ABI_VERSION, byref(options)),
                "options_new",
            )
            settings.apply(library, options)
            # The handle is written into self._handle, so an interrupt right
            # after the call still leaves it for __del__ to free.
            status = library.rustleaks_engine_new(options, byref(self._handle), byref(error))
            if status != _native.OK:
                raise _take_error(library, status, error)
            built = _test_hook_after_engine_new
            if built is not None:
                built()
        finally:
            _release(library.rustleaks_error_free, error)
            _release(library.rustleaks_options_free, options)
        count = c_size_t()
        _check(library.rustleaks_engine_workers(self._handle, byref(count)), "engine_workers")
        self._workers = count.value
        # The package checks sizes with the engine's own limit before each
        # native call, and the library checks again.
        limit = c_uint64()
        _check(
            library.rustleaks_engine_max_input_bytes(self._handle, byref(limit)),
            "engine_max_input_bytes",
        )
        self._max_input_bytes = limit.value
        self._rules = _read_rules(library, self._handle)
        # Guards the check and the registration of a scan, and close. It is
        # only ever entered with ``with``, which takes and releases it in C,
        # so an interrupt cannot leave it held.
        self._lock = threading.Lock()
        # One entry for each scan that holds a worker, from its key to the
        # thread that runs it. Adding or removing an entry is one step, so an
        # interrupt cannot leave a scan half registered.
        self._active: dict[object, int] = {}
        self._closed = False
        _live_engines.add(self)

    @property
    def workers(self) -> int:
        """How many scans the engine runs at once."""
        return self._workers

    @property
    def max_input_bytes(self) -> int:
        """The longest input in bytes, or ``UNLIMITED`` when there is no
        limit."""
        return self._max_input_bytes

    @property
    def closed(self) -> bool:
        """Whether the engine is closed."""
        return self._closed

    @property
    def rules(self) -> tuple[Rule, ...]:
        """The rules that can report findings, in report order, after the
        ``rules`` selection."""
        return self._rules

    def scan(
        self,
        data: bytes | bytearray | memoryview,
        *,
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes] | None = None,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
        budget: Budget | None = None,
        allow_comments: bool | None = None,
        decode_depth: int | None = None,
        base64_mode: Base64Mode | None = None,
        redaction: int | None = None,
    ) -> ScanResult:
        """Scans bytes and returns a ``ScanResult`` with the findings in
        report order and what the scan used.

        Empty ``findings`` mean that the whole input was scanned and nothing
        was found. A scan that stops early raises an ``IncompleteScanError``
        and never returns partial findings.

        ``data``
            Any bytes-like object, such as ``bytes``, ``bytearray`` or
            ``memoryview``. A ``bytes`` object is scanned without a copy in
            Python; any other object is copied once, before the scan, so
            changes to it during the scan do not matter. A ``str`` raises
            ``TypeError``; use ``scan_text``.
        ``path``
            The path that path rules and path allowlists test, and that
            findings report: a ``str``, ``bytes`` or ``os.PathLike``. A
            ``str`` path is encoded as strict UTF-8, and ``bytes`` pass
            unchanged, so a file name that is not UTF-8 works as ``bytes``.
            At most 32,768 bytes. The package does not open it. The default,
            ``""`` and ``b""`` mean no path.
        ``timeout``
            Seconds, 0 or more. It covers the wait for a free worker and the
            scan. The default is no timeout.
        ``cancel``
            A ``CancelToken`` that stops the scan when it is cancelled.
        ``budget``, ``allow_comments``, ``decode_depth``, ``base64_mode``, ``redaction``
            Override the engine's option of the same name for this scan; see
            ``Engine``. A ``budget`` overrides the engine's budget field by
            field. ``None`` keeps the engine's value.

        Raises, checking in this order:

        - ``TypeError`` for an argument of the wrong type, ``ValueError``
          for a value out of range, such as a ``path`` longer than 32,768
          bytes, and ``TextEncodingError`` for a ``str`` path that UTF-8
          cannot encode.
        - ``InputTooLargeError`` when the input is longer than
          ``max_input_bytes``.
        - ``ClosedError`` when the engine is closed.
        - ``ScanCancelledError`` when ``cancel`` is cancelled, and
          ``ScanTimeoutError`` when the ``timeout`` has passed, before or
          while the scan waits for a worker.
        - ``ScanTimeoutError``, ``ScanCancelledError`` or
          ``BudgetExceededError``, all ``IncompleteScanError``, when the
          scan stops early.
        - ``LibraryError`` when the native library fails inside.
        """
        if isinstance(data, str):
            raise TypeError("scan() needs a bytes-like object; use scan_text() for str")
        try:
            view = memoryview(data)
        except TypeError:
            raise TypeError(
                f"scan() needs a bytes-like object, not {type(data).__name__}"
            ) from None
        with view:
            size = view.nbytes
            request = _scan_request(
                path=path,
                timeout=timeout,
                cancel=cancel,
                budget=budget,
                allow_comments=allow_comments,
                decode_depth=decode_depth,
                base64_mode=base64_mode,
                redaction=redaction,
            )
            self._check_size(size)
            if type(data) is bytes:
                payload = data
            else:
                payload = view.tobytes()
        return self._run(payload, request)

    def scan_text(
        self,
        text: str,
        *,
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes] | None = None,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
        budget: Budget | None = None,
        allow_comments: bool | None = None,
        decode_depth: int | None = None,
        base64_mode: Base64Mode | None = None,
        redaction: int | None = None,
    ) -> ScanResult:
        """Scans text encoded as strict UTF-8, as ``scan`` scans bytes.

        It takes the same options, returns the same ``ScanResult`` and raises
        the same errors as ``scan``. Byte offsets and columns in the
        findings count UTF-8 bytes, not characters, and ``max_input_bytes``
        applies to the encoded bytes. Raises ``TypeError`` for a value that
        is not a ``str``, and ``TextEncodingError`` for text that UTF-8
        cannot encode, such as a lone surrogate.

        One check comes out of the order of ``scan``: a text with more
        characters than ``max_input_bytes`` raises ``InputTooLargeError``
        before it is encoded, so a lone surrogate in it is not reported.
        Checking the encoding first would encode the whole text only to
        reject it.
        """
        if not isinstance(text, str):
            raise TypeError(f"scan_text() needs a str, not {type(text).__name__}")
        request = _scan_request(
            path=path,
            timeout=timeout,
            cancel=cancel,
            budget=budget,
            allow_comments=allow_comments,
            decode_depth=decode_depth,
            base64_mode=base64_mode,
            redaction=redaction,
        )
        # Every character takes at least one byte, so a long text fails
        # before it is encoded, ahead of the encoding check; the docstring
        # names this exception to the check order.
        self._check_size(len(text))
        payload = _encode_text("text", text)
        self._check_size(len(payload))
        return self._run(payload, request)

    def close(self) -> None:
        """Closes the engine and frees it.

        New scans, and scans that wait for a worker, raise ``ClosedError``.
        Running scans are not cancelled: ``close`` waits until they return.
        Calling ``close`` again does nothing. Do not call it from a signal
        handler or from another place that can run in the middle of a scan
        on the same thread: it would wait for that scan. When that scan is
        already running in the library, ``close`` raises ``RuntimeError``;
        when the thread is still starting or ending the scan, ``close`` can
        wait forever.
        """
        if getattr(self, "_lock", None) is None:
            return
        if threading.get_ident() in self._active.values():
            raise RuntimeError(
                "close() was called on a thread that is inside a scan of this "
                "engine, for example from a signal handler; it would wait forever"
            )
        with self._lock:
            self._closed = True
        wait = _SHORTEST_WAIT
        while self._active:
            time.sleep(wait)
            wait = min(wait * 2, _LONGEST_WAIT)
        with self._lock:
            handle = self._handle
            if handle:
                self._handle = POINTER(_native.Engine)()
                _check(self._library.rustleaks_engine_free(handle), "engine_free")
        _live_engines.discard(self)

    def __enter__(self) -> Engine:
        if self._closed:
            raise ClosedError("the engine is closed")
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if self._closed else "open"
        rules = len(getattr(self, "_rules", ()))
        workers = getattr(self, "_workers", 0)
        return f"<rustleaks.Engine {state} rules={rules} workers={workers}>"

    def __del__(self) -> None:
        # Every scan holds a reference to its engine, so no scan uses the
        # handle when the engine is collected.
        handle = getattr(self, "_handle", None)
        if handle:
            self._handle = POINTER(_native.Engine)()
            try:
                self._library.rustleaks_engine_free(handle)
            except Exception:
                pass

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        _no_pickle(self)

    def __copy__(self) -> NoReturn:
        _no_copy(self)

    def __deepcopy__(self, memo: object) -> NoReturn:
        _no_copy(self)

    def _check_size(self, size: int) -> None:
        limit = self._max_input_bytes
        if limit != UNLIMITED and size > limit:
            raise InputTooLargeError(
                f"the input is longer than the limit of {limit} bytes",
                size,
                limit,
            )

    def _after_fork_in_child(self) -> None:
        # The engine's scan threads do not exist in the child, so the handle
        # is dropped without freeing it. The locks may have been held by a
        # thread of the parent.
        self._handle = POINTER(_native.Engine)()
        self._lock = threading.Lock()
        self._active = {}
        self._closed = True

    @property
    def _in_flight(self) -> int:
        """How many scans hold a worker."""
        return len(self._active)

    def _acquire(self, key: object, deadline: float | None, cancel: CancelToken | None) -> None:
        """Waits for a free worker and registers ``key`` as a running scan.

        Call it inside the ``try`` whose ``finally`` removes ``key`` from
        ``_active``. The registration is one dictionary store under the
        lock, so an interrupt leaves the scan either registered or not, and
        the removal handles both.
        """
        wait = _SHORTEST_WAIT
        while True:
            with self._lock:
                if self._closed:
                    raise ClosedError("the engine is closed")
                if cancel is not None and cancel.cancelled:
                    raise ScanCancelledError(
                        "the scan was cancelled before it started",
                        termination="cancelled",
                        usage=Usage(),
                    )
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise ScanTimeoutError(
                        "the timeout passed before the scan started",
                        termination="timeout",
                        usage=Usage(),
                    )
                if len(self._active) < self._workers:
                    self._active[key] = threading.get_ident()
                    return
            pause = wait
            if remaining is not None:
                pause = min(pause, remaining)
            time.sleep(pause)
            wait = min(wait * 2, _LONGEST_WAIT)

    def _run(self, payload: bytes, request: _ScanRequest) -> ScanResult:
        if self._closed:
            raise ClosedError("the engine is closed")
        deadline = None
        if request.timeout is not None:
            deadline = time.monotonic() + request.timeout
        key = object()
        try:
            self._acquire(key, deadline, request.cancel)
            # close() frees the handle only when no scan is registered.
            handle = self._handle
            hook = _test_hook_before_native
            if hook is not None:
                hook(self)
            return self._scan_native(handle, payload, request, deadline)
        finally:
            # One call with no Python frame in between, so an interrupt
            # cannot skip it.
            self._active.pop(key, None)

    def _scan_native(
        self,
        handle: ctypes._Pointer[_native.Engine],
        payload: bytes,
        request: _ScanRequest,
        deadline: float | None,
    ) -> ScanResult:
        library = self._library
        args = request.args
        if deadline is not None:
            remaining = max(0.0, deadline - time.monotonic())
            args.overrides |= _native.SCAN_SET_DEADLINE
            args.deadline_ns = min(int(remaining * 1e9), UNLIMITED)
        cancel = request.cancel._handle if request.cancel is not None else None
        result = POINTER(_native.Result)()
        error = POINTER(_native.Error)()
        try:
            status = library.rustleaks_scan(
                handle,
                payload,
                len(payload),
                byref(args),
                cancel,
                byref(result),
                byref(error),
            )
            if status != _native.OK:
                failure = _take_error(library, status, error)
                if status == _native.ERROR_INPUT_TOO_LARGE:
                    limit = self._max_input_bytes
                    raise InputTooLargeError(str(failure), len(payload), limit)
                raise failure
            return _read_result(library, result, request.path)
        finally:
            _release(library.rustleaks_error_free, error)
            _release(library.rustleaks_result_free, result)


def _release(free: Callable[[Any], int], box: ctypes._Pointer[Any]) -> None:
    """Frees the handle in ``box``. It clears the box first, so an interrupt
    between the two leaks the handle but never frees it twice."""
    if box:
        handle = ctypes.cast(box, type(box))
        ctypes.memset(ctypes.addressof(box), 0, ctypes.sizeof(box))
        free(handle)


class _EngineSettings:
    __slots__ = ("baseline", "bools", "config", "ignore_files", "rule_ids", "u64")

    def __init__(self) -> None:
        self.config: bytes | None = None
        self.rule_ids: list[bytes] = []
        self.ignore_files: list[bytes] = []
        self.baseline: bytes | None = None
        self.u64: list[tuple[int, int]] = []
        self.bools: list[tuple[int, int]] = []

    def apply(self, library: ctypes.CDLL, options: ctypes._Pointer[_native.Options]) -> None:
        if self.config is not None:
            _check(
                library.rustleaks_options_set_config(options, self.config, len(self.config)),
                "options_set_config",
            )
        for rule_id in self.rule_ids:
            _check(
                library.rustleaks_options_add_rule_id(options, rule_id, len(rule_id)),
                "options_add_rule_id",
            )
        for ignores in self.ignore_files:
            _check(
                library.rustleaks_options_add_ignore_file(options, ignores, len(ignores)),
                "options_add_ignore_file",
            )
        if self.baseline is not None:
            _check(
                library.rustleaks_options_set_baseline(options, self.baseline, len(self.baseline)),
                "options_set_baseline",
            )
        for key, value in self.u64:
            _check(library.rustleaks_options_set_u64(options, key, value), "options_set_u64")
        for key, flag in self.bools:
            _check(library.rustleaks_options_set_bool(options, key, flag), "options_set_bool")


def _text_or_bytes(field: str, value: object) -> bytes:
    if isinstance(value, str):
        return _encode_text(field, value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{field} must be a str or bytes, not {type(value).__name__}")


def _engine_settings(
    *,
    rules: Iterable[str] | None,
    config: str | bytes | None,
    ignore_files: Iterable[str | bytes] | None,
    baseline: str | bytes | None,
    workers: int | None,
    max_input_bytes: int | None,
    budget: Budget | None,
    allow_comments: bool | None,
    decode_depth: int | None,
    base64_mode: Base64Mode | None,
    redaction: int | None,
) -> _EngineSettings:
    settings = _EngineSettings()
    if config is not None:
        settings.config = _text_or_bytes("config", config)
    if ignore_files is not None:
        if isinstance(ignore_files, (str, bytes, bytearray, memoryview)):
            raise TypeError("ignore_files must be a list of ignore files, not one file")
        for index, ignores in enumerate(ignore_files):
            settings.ignore_files.append(_text_or_bytes(f"ignore_files[{index}]", ignores))
    if baseline is not None:
        settings.baseline = _text_or_bytes("baseline", baseline)
    if rules is not None:
        if isinstance(rules, (str, bytes)):
            raise TypeError("rules must be a list of rule IDs, not one string")
        for index, rule_id in enumerate(rules):
            if not isinstance(rule_id, str):
                raise TypeError(f"each rule ID must be a str, not {type(rule_id).__name__}")
            settings.rule_ids.append(_encode_text(f"rules[{index}]", rule_id))
        if not settings.rule_ids:
            raise ValueError("rules must name at least one rule; pass None for every rule")
    if workers is not None:
        value = _check_int("workers", workers, 1, _native.MAX_WORKERS)
        settings.u64.append((_native.OPTION_WORKERS, value))
    if max_input_bytes is not None:
        value = _check_int("max_input_bytes", max_input_bytes, 0, UNLIMITED)
        settings.u64.append((_native.OPTION_MAX_INPUT_BYTES, value))
    if budget is not None:
        for name, key, _bit in _BUDGET_FIELDS:
            limit = getattr(_check_budget(budget), name)
            if limit is not None:
                settings.u64.append((key, limit))
    if allow_comments is not None:
        flag = _check_bool("allow_comments", allow_comments)
        settings.bools.append((_native.OPTION_ALLOW_COMMENTS, int(flag)))
    if decode_depth is not None:
        value = _check_int("decode_depth", decode_depth, 0, UNLIMITED)
        settings.u64.append((_native.OPTION_DECODE_DEPTH, value))
    if base64_mode is not None:
        settings.u64.append((_native.OPTION_BASE64_MODE, _check_base64_mode(base64_mode)))
    if redaction is not None:
        value = _check_int("redaction", redaction, 0, 100)
        settings.u64.append((_native.OPTION_REDACTION_PERCENT, value))
    return settings


class _ScanRequest:
    __slots__ = ("args", "cancel", "path", "timeout")

    def __init__(
        self,
        args: _native.ScanArgs,
        path: str | bytes | None,
        timeout: float | None,
        cancel: CancelToken | None,
    ) -> None:
        self.args = args
        self.path = path
        self.timeout = timeout
        self.cancel = cancel


def _scan_request(
    *,
    path: object,
    timeout: object,
    cancel: object,
    budget: object,
    allow_comments: object,
    decode_depth: object,
    base64_mode: object,
    redaction: object,
) -> _ScanRequest:
    args = _native.ScanArgs()
    reported_path, path_bytes = _check_path(path)
    if path_bytes:
        args.path = path_bytes
        args.path_len = len(path_bytes)
    seconds = _check_timeout(timeout)
    token: CancelToken | None = None
    if cancel is not None:
        if not isinstance(cancel, CancelToken):
            raise TypeError(f"cancel must be a rustleaks.CancelToken, not {type(cancel).__name__}")
        token = cancel
    overrides = 0
    if budget is not None:
        for name, _key, bit in _BUDGET_FIELDS:
            limit = getattr(_check_budget(budget), name)
            if limit is not None:
                overrides |= bit
                setattr(args, "max_" + name, limit)
    if allow_comments is not None:
        overrides |= _native.SCAN_SET_ALLOW_COMMENTS
        args.allow_comments = int(_check_bool("allow_comments", allow_comments))
    if decode_depth is not None:
        overrides |= _native.SCAN_SET_DECODE_DEPTH
        args.decode_depth = _check_int("decode_depth", decode_depth, 0, UNLIMITED)
    if base64_mode is not None:
        overrides |= _native.SCAN_SET_BASE64_MODE
        args.base64_mode = _check_base64_mode(base64_mode)
    if redaction is not None:
        overrides |= _native.SCAN_SET_REDACTION_PERCENT
        args.redaction_percent = _check_int("redaction", redaction, 0, 100)
    args.overrides = overrides
    return _ScanRequest(args, reported_path, seconds, token)


def _read_rules(library: ctypes.CDLL, handle: ctypes._Pointer[_native.Engine]) -> tuple[Rule, ...]:
    count = c_size_t()
    _check(library.rustleaks_engine_rule_count(handle, byref(count)), "engine_rule_count")
    rules = []
    view = _native.RuleView()
    for index in range(count.value):
        _check(library.rustleaks_engine_rule(handle, index, byref(view)), "engine_rule")
        rules.append(
            Rule(
                id=_native.read_text(view.id),
                description=_native.read_text(view.description),
                tags=_native.read_list(view.tags, view.tag_count),
                keywords=_native.read_list(view.keywords, view.keyword_count),
            )
        )
    return tuple(rules)


def _usage(status: _native.StatusView) -> Usage:
    return Usage(
        decoded_bytes=status.decoded_bytes,
        work_units=status.work_units,
        finding_records=status.finding_records,
        finding_payload_bytes=status.finding_payload_bytes,
        collected_spans=status.collected_spans,
        normalization_bytes=status.normalization_bytes,
    )


def _incomplete(status: _native.StatusView) -> IncompleteScanError:
    usage = _usage(status)
    termination = status.termination
    if termination == _native.TERMINATION_CANCELLED:
        return ScanCancelledError(
            "the scan was cancelled", termination="cancelled", usage=usage
        )
    if termination == _native.TERMINATION_DEADLINE:
        return ScanTimeoutError(
            "the timeout passed before the scan finished", termination="timeout", usage=usage
        )
    if termination == _native.TERMINATION_BUDGET:
        budget = _BUDGET_NAMES.get(status.budget)
        return BudgetExceededError(
            f"the scan stopped because the {budget or 'unknown'} budget ran out "
            f"(limit {status.limit}, used {status.consumed}, "
            f"asked for {status.requested})",
            termination="budget",
            usage=usage,
            budget=budget,
            limit=status.limit,
            consumed=status.consumed,
            requested=status.requested,
        )
    return IncompleteScanError(
        "the scan stopped early for a reason this version does not name",
        termination="other",
        usage=usage,
    )


def _read_result(
    library: ctypes.CDLL, result: ctypes._Pointer[_native.Result], path: str | bytes | None
) -> ScanResult:
    status = _native.StatusView()
    _check(library.rustleaks_result_status(result, byref(status)), "result_status")
    if status.termination != _native.TERMINATION_COMPLETE:
        raise _incomplete(status)
    count = c_size_t()
    _check(library.rustleaks_result_count(result, byref(count)), "result_count")
    findings = []
    view = _native.FindingView()
    required_view = _native.RequiredView()
    # Equal line views share one bytes object, and equal rule text one str.
    lines: dict[tuple[int | None, int], bytes] = {}
    texts: dict[bytes, str] = {}
    tag_lists: dict[tuple[str, ...], tuple[str, ...]] = {}

    def text(field: _native.Bytes) -> str:
        raw = _native.read_bytes(field)
        value = texts.get(raw)
        if value is None:
            value = texts[raw] = raw.decode("utf-8")
        return value

    for index in range(count.value):
        _check(library.rustleaks_result_finding(result, index, byref(view)), "result_finding")
        key = (view.line.ptr, view.line.len)
        line = lines.get(key)
        if line is None:
            line = lines[key] = _native.read_bytes(view.line)
        tags = tuple(text(view.tags[i]) for i in range(view.tag_count))
        tags = tag_lists.setdefault(tags, tags)
        required = []
        for slot in range(view.required_count):
            _check(
                library.rustleaks_result_required(result, index, slot, byref(required_view)),
                "result_required",
            )
            required.append(_required_finding(required_view, text))
        findings.append(
            Finding(
                rule_id=text(view.rule_id),
                description=text(view.description),
                tags=tags,
                secret=_native.read_bytes(view.secret),
                match=_native.read_bytes(view.match_text),
                line=line,
                start_line=view.start_line,
                end_line=view.end_line,
                start_column=view.start_column,
                end_column=view.end_column,
                last_line=view.last_line,
                last_column=view.last_column,
                secret_range=(
                    range(view.secret_start, view.secret_end) if view.secret_range_exact else None
                ),
                match_range=(
                    range(view.match_start, view.match_end) if view.match_range_exact else None
                ),
                entropy=view.entropy,
                path=path,
                fingerprint=_fingerprint(view.fingerprint, path),
                required=tuple(required),
            )
        )
    return ScanResult(findings=tuple(findings), usage=_usage(status))


def _fingerprint(field: _native.Bytes, path: str | bytes | None) -> str | bytes:
    """The fingerprint, as ``bytes`` for a ``bytes`` path and as ``str``
    otherwise. A ``str`` path was encoded as strict UTF-8, so the
    fingerprint decodes."""
    raw = _native.read_bytes(field)
    return raw if isinstance(path, bytes) else raw.decode("utf-8")


def _required_finding(
    view: _native.RequiredView, text: Callable[[_native.Bytes], str]
) -> RequiredFinding:
    return RequiredFinding(
        rule_id=text(view.rule_id),
        secret=_native.read_bytes(view.secret),
        match=_native.read_bytes(view.match_text),
        line=_native.read_bytes(view.line),
        start_line=view.start_line,
        end_line=view.end_line,
        start_column=view.start_column,
        end_column=view.end_column,
        last_line=view.last_line,
        last_column=view.last_column,
        secret_range=(
            range(view.secret_start, view.secret_end) if view.secret_range_exact else None
        ),
        match_range=(range(view.match_start, view.match_end) if view.match_range_exact else None),
    )


def _after_fork_in_child() -> None:
    _native.reset_lock_after_fork()
    for engine in list(_live_engines):
        engine._after_fork_in_child()
    _live_engines.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
