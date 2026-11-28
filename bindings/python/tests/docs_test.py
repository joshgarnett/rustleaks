"""Runs the examples in the docstrings and the Python guide, and checks that
the README is the guide's generated copy."""

from __future__ import annotations

import doctest
import inspect
import os
import re
import tomllib
import unittest

import readme
import support

import rustleaks

FENCE = re.compile(r"^```python\n(.*?)^```$", re.M | re.S)


def python_blocks(path: str) -> list[str]:
    with open(path, encoding="utf-8") as file:
        return FENCE.findall(file.read())


def doc_path(name: str) -> str:
    paths = [path for path in support.doc_paths() if os.path.basename(path) == name]
    if len(paths) != 1:
        raise RuntimeError(f"RUSTLEAKS_TEST_DOCS has {len(paths)} files named {name}")
    return paths[0]


def public_objects() -> list[tuple[str, object]]:
    return [
        (name, getattr(rustleaks, name))
        for name in rustleaks.__all__
        if inspect.isclass(getattr(rustleaks, name))
    ]


class DocsTest(unittest.TestCase):
    def test_docstrings(self) -> None:
        # The public classes live in private modules, so the examples of
        # each one are collected from the object that rustleaks exports.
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

    def test_guide_examples(self) -> None:
        path = doc_path("python.md")
        blocks = python_blocks(path)
        for index, block in enumerate(blocks):
            with self.subTest(f"python.md example {index + 1}"):
                code = compile(block, f"{path} example {index + 1}", "exec")
                exec(code, {"__name__": "__example__"})  # noqa: S102
        self.assertGreater(len(blocks), 5)

    def test_readme_is_the_generated_guide(self) -> None:
        with open(doc_path("python.md"), encoding="utf-8") as file:
            guide = file.read()
        with open(doc_path("README.md"), encoding="utf-8") as file:
            current = file.read()
        self.assertEqual(
            current,
            readme.render(guide),
            "bindings/python/README.md is out of date; run bazelisk run //bindings/python:readme",
        )

    def test_guide_installs_the_package_version(self) -> None:
        with open(support.runfile(os.environ["RUSTLEAKS_TEST_PYPROJECT"]), "rb") as file:
            version = tomllib.load(file)["project"]["version"]
        with open(doc_path("python.md"), encoding="utf-8") as file:
            pins = re.findall(r"rustleaks==([^\s`]+)", file.read())
        self.assertGreater(len(pins), 3)
        self.assertEqual(set(pins), {version})

    def test_readme_transform(self) -> None:
        guide = (
            "# Using it\n\nSee [rules](built-in-rules.md#list), [errors](#errors),"
            " [code](../../bindings/python/examples/) and [site](https://example.com/).\n\n"
            "<!-- pypi-readme: skip -->\nOnly in the guide.\n<!-- pypi-readme: end skip -->\n\n"
            "```python\nx = [1](2)\n\n\ny = 1\n```\n"
        )
        rendered = readme.render(guide)
        base = "https://github.com/joshgarnett/rustleaks"
        self.assertTrue(rendered.startswith(readme.HEADER + "\n# rustleaks for Python\n\n"))
        self.assertIn(f"[rules]({base}/blob/main/docs/user/built-in-rules.md#list)", rendered)
        self.assertIn(f"[errors]({base}/blob/main/docs/user/python.md#errors)", rendered)
        self.assertIn(f"[code]({base}/tree/main/bindings/python/examples/)", rendered)
        self.assertIn("[site](https://example.com/)", rendered)
        self.assertNotIn("Only in the guide", rendered)
        self.assertNotIn("\n\n\n", rendered.split("```python")[0])
        # Code blocks are kept as they are.
        self.assertIn("```python\nx = [1](2)\n\n\ny = 1\n```\n", rendered)
        self.assertTrue(rendered.endswith(readme.LICENSE))
        for broken in (
            "no title\n",
            "# T\n<!-- pypi-readme: skip -->\n",
            "# T\n<!-- pypi-readme: end skip -->\n",
            "# T\n[x](../../../outside.md)\n",
        ):
            with self.subTest(broken), self.assertRaises(ValueError):
                readme.render(broken)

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
