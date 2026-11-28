"""Tests of the public names: exports, module paths, docstrings, type hints
and pickling."""

from __future__ import annotations

import inspect
import pickle
import typing
import unittest

import support

import rustleaks
from rustleaks import _engine, _errors, _native, _types

PRIVATE_MODULES = (_engine, _errors, _types)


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

    def test_classes_report_the_package_as_their_module(self) -> None:
        for name in rustleaks.__all__:
            value = getattr(rustleaks, name)
            if inspect.isclass(value):
                with self.subTest(name):
                    self.assertEqual(value.__module__, "rustleaks")
                    self.assertEqual(repr(value), f"<class 'rustleaks.{name}'>")
                    self.assertTrue(inspect.getdoc(value))
        # The ctypes declarations keep their own module.
        self.assertEqual(_native.Engine.__module__, "rustleaks._native")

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

    def test_values_and_errors_pickle_by_their_public_names(self) -> None:
        values = [
            rustleaks.Budget(work_units=5, collected_spans=rustleaks.UNLIMITED),
            rustleaks.Usage(decoded_bytes=3),
            rustleaks.Rule(id="r", description="d", tags=("t",), keywords=("k",)),
        ]
        for value in values:
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                with self.subTest(type(value).__name__, protocol=protocol):
                    data = pickle.dumps(value, protocol)
                    self.assertNotIn(b"rustleaks._types", data)
                    self.assertEqual(pickle.loads(data), value)
        errors = [
            rustleaks.ConfigError("bad", "config"),
            rustleaks.InputTooLargeError("long", 5, 4),
            rustleaks.TextEncodingError("text", 2),
            rustleaks.ClosedError("closed"),
            rustleaks.ScanTimeoutError("late", termination="timeout", usage=rustleaks.Usage()),
        ]
        for error in errors:
            with self.subTest(type(error).__name__):
                copied = pickle.loads(pickle.dumps(error))
                self.assertIs(type(copied), type(error))
                self.assertEqual(vars(copied), vars(error))
                self.assertEqual(str(copied), str(error))
                self.assertTrue(repr(copied).startswith(type(error).__name__ + "("))

    def test_pickles_that_name_the_private_modules_still_load(self) -> None:
        # Version 0.3.0a1 pickled errors and values under rustleaks._errors
        # and rustleaks._types.
        cases = [
            (rustleaks.ConfigError, "rustleaks._errors", rustleaks.ConfigError("bad", "config")),
            (rustleaks.Usage, "rustleaks._types", rustleaks.Usage(work_units=2)),
        ]
        for cls, old_module, value in cases:
            with self.subTest(cls.__name__):
                cls.__module__ = old_module
                try:
                    data = pickle.dumps(value)
                finally:
                    cls.__module__ = "rustleaks"
                self.assertIn(old_module.encode(), data)
                copied = pickle.loads(data)
                self.assertIs(type(copied), cls)
                self.assertEqual(repr(copied), repr(value))
                self.assertEqual(getattr(copied, "kind", None), getattr(value, "kind", None))

    def test_engine_and_token_reprs(self) -> None:
        with rustleaks.Engine(config=support.MARKER_CONFIG) as engine:
            self.assertRegex(repr(engine), r"^<rustleaks\.Engine open rules=1 workers=\d+>$")
        self.assertEqual(repr(rustleaks.CancelToken()), "<rustleaks.CancelToken not cancelled>")


if __name__ == "__main__":
    unittest.main()
