"""Scan bytes and text for secrets with the Rustleaks engine.

The package runs the engine of the ``rustleaks`` command in this process,
through a native library inside the package. It scans data that you give
it: it reads no files, runs no Git and does not install the ``rustleaks``
command.

Start with these names:

- ``Engine``: build one with the rules you want, reuse it from any thread,
  and call ``scan`` for bytes or ``scan_text`` for ``str``.
- ``Finding``: one result, with the rule, the position and the secret.
- ``Budget``, ``CancelToken`` and the ``timeout`` argument of ``scan``:
  limits for input that other people control.
- ``Error``: the base class of every error of the package.

Three rules of use:

- Build one engine and reuse it. Building one compiles every rule.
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
...     findings = engine.scan(b"name = MARK-ABCD\\n", path="config/app.env")
>>> [(f.rule_id, f.secret, f.start_line, f.secret_range) for f in findings]
[('example-marker', b'ABCD', 1, range(12, 16))]

``UNLIMITED`` turns a limit off. ``__version__`` is the package version in
PEP 440 form, such as ``0.3.0a1`` for Rustleaks 0.3.0-alpha.1. The type
aliases ``Base64Mode``, ``BudgetName``, ``ConfigErrorKind``, ``LibraryKind``
and ``Termination`` name the string values that options and error
attributes take.

The full guide is the package's long description:
``importlib.metadata.metadata("rustleaks")["Description"]`` returns it for
the installed version. It is also at
https://github.com/joshgarnett/rustleaks/blob/main/docs/user/python.md.
"""

from ._engine import Base64Mode, CancelToken, Engine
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
from ._types import UNLIMITED, Budget, Finding, Rule, Usage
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
    "Rule",
    "ScanCancelledError",
    "ScanTimeoutError",
    "Termination",
    "TextEncodingError",
    "Usage",
    "__version__",
]

# The public classes report this package as their module, so help(), reprs,
# tracebacks and pickles name rustleaks.Engine and not a private module.
for _value in list(globals().values()):
    if isinstance(_value, type) and _value.__module__.startswith(__name__ + "._"):
        _value.__module__ = __name__
del _value
