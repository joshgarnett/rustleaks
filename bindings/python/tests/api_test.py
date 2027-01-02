"""Tests of the public names: exports, docstrings, source, type hints and
pickling."""

from __future__ import annotations

import inspect
import pickle
import typing
import unittest

import support

import rustleaks
from rustleaks import _engine, _errors, _redact, _types

PRIVATE_MODULES = (_engine, _errors, _redact, _types)


class PublicNamesTest(unittest.TestCase):
    def test_every_public_name_of_the_modules_is_exported(self) -> None:
        for module in PRIVATE_MODULES:
            for name in module.__all__:
                with self.subTest(f"{module.__name__}.{name}"):
                    self.assertIn(name, rustleaks.__all__)
                    self.assertIs(getattr(rustleaks, name), getattr(module, name))

    def test_type_aliases_name_their_values(self) -> None:
        aliases = {
            "Base64Mode": ("compatible", "extended"),
            "BudgetName": (
                "decoded_bytes",
                "work_units",
                "finding_records",
                "finding_payload_bytes",
                "collected_spans",
                "normalization_bytes",
            ),
            "ConfigErrorKind": ("config", "rule_selection"),
            "LibraryKind": ("load", "version", "engine", "panic"),
            "Termination": ("cancelled", "timeout", "budget", "other"),
        }
        for name, values in aliases.items():
            with self.subTest(name):
                self.assertEqual(typing.get_args(getattr(rustleaks, name)), values)
        budget_fields = tuple(rustleaks.Budget.__dataclass_fields__)
        self.assertEqual(typing.get_args(rustleaks.BudgetName), budget_fields)

    def test_public_classes_have_docstrings_and_source(self) -> None:
        for name in rustleaks.__all__:
            value = getattr(rustleaks, name)
            if inspect.isclass(value):
                with self.subTest(name):
                    self.assertTrue(inspect.getdoc(value))
                    # Editors, debuggers and IPython's ?? read the source.
                    self.assertTrue(inspect.getsourcefile(value))
                    self.assertIn(f"class {name}", inspect.getsource(value))
        self.assertIn("def scan(", inspect.getsource(rustleaks.Engine))
        self.assertTrue(inspect.getsourcefile(rustleaks.Engine).endswith("_engine.py"))

    def test_type_hints_resolve(self) -> None:
        for name in rustleaks.__all__:
            value = getattr(rustleaks, name)
            if not inspect.isclass(value):
                continue
            with self.subTest(name):
                typing.get_type_hints(value)
                for member_name, member in vars(value).items():
                    if inspect.isfunction(member) and not member_name.startswith("_"):
                        typing.get_type_hints(member)
        typing.get_type_hints(rustleaks.Engine.__init__)

    def test_values_and_errors_can_be_pickled(self) -> None:
        values = [
            rustleaks.Budget(work_units=5, collected_spans=rustleaks.UNLIMITED),
            rustleaks.Usage(decoded_bytes=3),
            rustleaks.Rule(id="r", description="d", tags=("t",), keywords=("k",)),
        ]
        for value in values:
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                with self.subTest(type(value).__name__, protocol=protocol):
                    self.assertEqual(pickle.loads(pickle.dumps(value, protocol)), value)
        errors = [
            rustleaks.ConfigError("bad", "config"),
            rustleaks.ConfigError("bad", "rule_selection"),
            rustleaks.LibraryError("bad", "panic"),
            rustleaks.InputTooLargeError("long", 5, 4),
            rustleaks.TextEncodingError("text", 2, "path"),
            rustleaks.ClosedError("closed"),
            rustleaks.ScanTimeoutError("late", termination="timeout", usage=rustleaks.Usage()),
            rustleaks.BudgetExceededError(
                "budget",
                termination="budget",
                usage=rustleaks.Usage(work_units=3),
                budget="work_units",
                limit=1,
                consumed=1,
                requested=2,
            ),
        ]
        for error in errors:
            with self.subTest(type(error).__name__, args=error.args):
                copied = pickle.loads(pickle.dumps(error))
                self.assertIs(type(copied), type(error))
                self.assertEqual(vars(copied), vars(error))
                self.assertEqual(str(copied), str(error))
        budget = pickle.loads(pickle.dumps(errors[-1]))
        self.assertEqual(budget.usage, rustleaks.Usage(work_units=3))
        self.assertEqual((budget.limit, budget.consumed, budget.requested), (1, 1, 2))
        self.assertEqual(pickle.loads(pickle.dumps(errors[1])).kind, "rule_selection")
        self.assertEqual(pickle.loads(pickle.dumps(errors[2])).kind, "panic")

    def test_engine_and_token_reprs(self) -> None:
        with rustleaks.Engine(config=support.MARKER_CONFIG) as engine:
            self.assertRegex(repr(engine), r"^<rustleaks\.Engine open rules=1 workers=\d+>$")
        self.assertEqual(repr(rustleaks.CancelToken()), "<rustleaks.CancelToken not cancelled>")


if __name__ == "__main__":
    unittest.main()
