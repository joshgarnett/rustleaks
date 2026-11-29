"""Runs every binding test module: each ``*_test.py`` file beside this one."""

from __future__ import annotations

import os
import sys
import unittest

import support


def module_names() -> list[str]:
    """The names of the test modules, so that a new one always runs."""
    folder = os.path.dirname(os.path.abspath(__file__))
    return sorted(name.removesuffix(".py") for name in os.listdir(folder) if name.endswith("_test.py"))


class InterpreterTest(unittest.TestCase):
    def test_interpreter_version(self) -> None:
        self.assertEqual(support.python_version(), os.environ["RUSTLEAKS_TEST_PYTHON"])
        # The tests run on standard builds, which have the GIL.
        if hasattr(sys, "_is_gil_enabled"):
            self.assertTrue(sys._is_gil_enabled())


def main() -> int:
    modules = module_names()
    if not modules:
        print("no *_test.py modules beside run_tests.py", file=sys.stderr)
        return 1
    loader = unittest.TestLoader()
    suite = unittest.TestSuite([loader.loadTestsFromTestCase(InterpreterTest)])
    for name in modules:
        suite.addTests(loader.loadTestsFromName(name))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
