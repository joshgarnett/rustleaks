"""Runs the examples in the docstrings and in the README, which is the Python
guide and the PyPI page."""

from __future__ import annotations

import doctest
import inspect
import os
import re
import tomllib
import unittest

import support

import rustleaks

FENCE = re.compile(r"^```python\n(.*?)^```$", re.M | re.S)
CODE = re.compile(r"^```.*?^```$", re.M | re.S)
# The target of an inline Markdown link: the text after "](" up to ")".
LINK = re.compile(r"\]\(([^)\s]+)\)")


def python_blocks(path: str) -> list[str]:
    with open(path, encoding="utf-8") as file:
        return FENCE.findall(file.read())


def readme_path() -> str:
    return support.runfile(os.environ["RUSTLEAKS_TEST_README"])


def public_objects() -> list[tuple[str, object]]:
    """The public classes and functions, whose docstrings hold examples."""
    return [
        (name, getattr(rustleaks, name))
        for name in rustleaks.__all__
        if inspect.isclass(getattr(rustleaks, name)) or inspect.isfunction(getattr(rustleaks, name))
    ]


class DocsTest(unittest.TestCase):
    def test_docstrings(self) -> None:
        # The public classes and functions live in private modules, so the
        # examples of each one are collected from the object that rustleaks
        # exports.
        runner = doctest.DocTestRunner(optionflags=doctest.ELLIPSIS)
        tests = doctest.DocTestFinder(recurse=False).find(rustleaks, "rustleaks")
        for name, value in public_objects():
            found = doctest.DocTestFinder().find(
                value, f"rustleaks.{name}", module=False, globs={"rustleaks": rustleaks}
            )
            tests.extend(found)
        for test in tests:
            with self.subTest(test.name):
                result = runner.run(test)
                self.assertEqual(result.failed, 0)
        self.assertGreater(runner.summarize(verbose=False).attempted, 0)

    def test_readme_examples(self) -> None:
        path = readme_path()
        blocks = python_blocks(path)
        for index, block in enumerate(blocks):
            with self.subTest(f"README.md example {index + 1}"):
                code = compile(block, f"{path} example {index + 1}", "exec")
                exec(code, {"__name__": "__example__"})
        self.assertGreater(len(blocks), 5)

    def test_readme_links_are_absolute(self) -> None:
        # PyPI shows the README as the project page and resolves no relative
        # link, and a version's page cannot be changed later.
        with open(readme_path(), encoding="utf-8") as file:
            text = file.read()
        outside_code = CODE.sub("", text)
        targets = LINK.findall(outside_code)
        self.assertGreater(len(targets), 10)
        for target in targets:
            with self.subTest(target):
                self.assertTrue(target.startswith("https://"), target)

    def test_readme_installs_the_package_version(self) -> None:
        with open(support.runfile(os.environ["RUSTLEAKS_TEST_PYPROJECT"]), "rb") as file:
            version = tomllib.load(file)["project"]["version"]
        with open(readme_path(), encoding="utf-8") as file:
            pins = re.findall(r"rustleaks==([^\s`]+)", file.read())
        self.assertGreater(len(pins), 3)
        self.assertEqual(set(pins), {version})

    def test_docstrings_describe_every_option(self) -> None:
        engine_doc = inspect.getdoc(rustleaks.Engine) or ""
        for name in inspect.signature(rustleaks.Engine).parameters:
            with self.subTest(f"Engine {name}"):
                self.assertIn(f"``{name}``", engine_doc)
        scan_doc = inspect.getdoc(rustleaks.Engine.scan) or ""
        for name in inspect.signature(rustleaks.Engine.scan).parameters:
            if name != "self":
                with self.subTest(f"scan {name}"):
                    self.assertIn(f"``{name}``", scan_doc)
        for cls in (rustleaks.Budget, rustleaks.Finding, rustleaks.Rule):
            doc = inspect.getdoc(cls) or ""
            for field in cls.__dataclass_fields__:
                with self.subTest(f"{cls.__name__}.{field}"):
                    self.assertIn(f"``{field}``", doc)


if __name__ == "__main__":
    unittest.main()
