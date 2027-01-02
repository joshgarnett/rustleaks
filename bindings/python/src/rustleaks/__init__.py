"""Scan bytes and text for secrets with the Rustleaks engine.

The package runs the engine of the ``rustleaks`` command in this process,
through a native library inside the package. It scans data that you give
it: it reads no files, runs no Git and does not install the ``rustleaks``
command.

Start with these names:

- ``Engine``: build one with the rules you want, reuse it from any thread,
  and call ``scan`` for bytes or ``scan_text`` for ``str``.
- ``ScanResult``: what a scan returns, with ``findings`` and ``usage``.
- ``Finding``: one result, with the rule, the position and the secret.
- ``Budget``, ``CancelToken`` and the ``timeout`` argument of ``scan``:
  limits for input that other people control.
- ``redact_text``: masks the secrets of findings in the scanned text, for
  text that you log or store.
- ``Error``: the base class of every error of the package.

Three rules of use:

- Build one engine and reuse it.
- Bytes go in, and byte offsets come out. Columns and ranges count bytes,
  also for ``scan_text``.
- Findings hold secrets. Log the finding, whose ``repr`` leaves out the
  secret, not its ``secret``, ``match`` or ``line``.

>>> import rustleaks
>>> config = '''
... [[rules]]
... id = "example-marker"
... regex = 'MARK-([A-Z]{4})'
... secretGroup = 1
... keywords = ["mark-"]
... '''
>>> with rustleaks.Engine(config=config) as engine:
...     result = engine.scan(b"name = MARK-ABCD\\n", path="config/app.env")
>>> [(f.rule_id, f.secret, f.start_line, f.secret_range) for f in result.findings]
[('example-marker', b'ABCD', 1, range(12, 16))]

``builtin_rules_sha256()`` returns the SHA-256 of the built-in rules, which
changes whenever a built-in rule changes:

>>> len(rustleaks.builtin_rules_sha256())
64

``UNLIMITED`` turns a limit off. ``__version__`` is the package version in
PEP 440 form, such as ``0.3.0a1`` for Rustleaks 0.3.0-alpha.1. The type
aliases ``Base64Mode``, ``BudgetName``, ``ConfigErrorKind``, ``LibraryKind``
and ``Termination`` name the string values that options and error
attributes take.

The full guide is the package's long description:
``importlib.metadata.metadata("rustleaks")["Description"]`` returns it for
the installed version. It is also at
https://github.com/joshgarnett/rustleaks/blob/main/bindings/python/README.md.
"""

from ._engine import Base64Mode, CancelToken, Engine, builtin_rules_sha256
from ._errors import (
    BudgetExceededError,
    BudgetName,
    ClosedError,
    ConfigError,
    ConfigErrorKind,
    Error,
    IncompleteScanError,
    InputTooLargeError,
    LibraryError,
    LibraryKind,
    ScanCancelledError,
    ScanTimeoutError,
    Termination,
    TextEncodingError,
)
from ._redact import redact_text
from ._types import UNLIMITED, Budget, Finding, RequiredFinding, Rule, ScanResult, Usage
from ._version import __version__

__all__ = [
    "UNLIMITED",
    "Base64Mode",
    "BudgetExceededError",
    "BudgetName",
    "Budget",
    "CancelToken",
    "ClosedError",
    "ConfigError",
    "ConfigErrorKind",
    "Engine",
    "Error",
    "Finding",
    "IncompleteScanError",
    "InputTooLargeError",
    "LibraryError",
    "LibraryKind",
    "RequiredFinding",
    "Rule",
    "ScanCancelledError",
    "ScanResult",
    "ScanTimeoutError",
    "Termination",
    "TextEncodingError",
    "Usage",
    "__version__",
    "builtin_rules_sha256",
    "redact_text",
]
