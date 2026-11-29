"""Runs the programs in bindings/python/examples with synthetic input.

Each program has a main(argv) that returns its exit code. The tests call
it in this process, which loads the library that Bazel built.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import time
import types
import unittest

import support

import rustleaks

NAMES = [
    "async_scan",
    "custom_rules",
    "safe_logging",
    "scan_file",
    "scan_tree",
    "untrusted_input",
]


def example(name: str) -> types.ModuleType:
    paths = [
        path
        for path in support.runfiles("RUSTLEAKS_TEST_EXAMPLES")
        if os.path.basename(path) == name + ".py"
    ]
    if len(paths) != 1:
        raise RuntimeError(f"RUSTLEAKS_TEST_EXAMPLES has {len(paths)} files named {name}.py")
    spec = importlib.util.spec_from_file_location(f"example_{name}", paths[0])
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Run:
    def __init__(self, code: int, stdout: str, stderr: str) -> None:
        self.code = code
        self.stdout = stdout
        self.stderr = stderr


def run(module: types.ModuleType, *args: str, stdin: bytes = b"") -> Run:
    stdout = io.StringIO()
    stderr = io.StringIO()
    saved = sys.stdin
    sys.stdin = io.TextIOWrapper(io.BytesIO(stdin))
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = module.main(list(args))
    finally:
        sys.stdin = saved
    return Run(code, stdout.getvalue(), stderr.getvalue())


def key_line() -> bytes:
    return b'aws_key = "' + support.aws_key() + b'"\n'


class ExamplesTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = directory.name

    def write(self, relative: str, data: bytes) -> str:
        path = os.path.join(self.folder, *relative.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as file:
            file.write(data)
        return path

    def assert_no_secret(self, result: Run) -> None:
        secret = support.aws_key().decode()
        self.assertNotIn(secret, result.stdout + result.stderr)

    def test_every_example_is_tested(self) -> None:
        names = sorted(
            os.path.basename(path)[: -len(".py")]
            for path in support.runfiles("RUSTLEAKS_TEST_EXAMPLES")
            if path.endswith(".py")
        )
        self.assertEqual(names, NAMES)
        for name in NAMES:
            with self.subTest(name):
                module = example(name)
                self.assertTrue(module.__doc__)
                usage = run(module, "--help", "x", "y")
                self.assertEqual(usage.code, 2)
                self.assertIn("Usage: python " + name + ".py", usage.stderr)

    def test_scan_file(self) -> None:
        module = example("scan_file")
        path = self.write("app.env", key_line())
        result = run(module, path)
        self.assertEqual(result.code, 1)
        self.assertEqual(result.stdout, f"{path}:1:12: aws-access-token\n")
        self.assert_no_secret(result)
        self.assertEqual(run(module, self.write("clean.txt", b"name = value\n")).code, 0)
        stdin = run(module, "-", stdin=key_line())
        self.assertEqual((stdin.code, stdin.stdout), (1, "-:1:12: aws-access-token\n"))
        missing = run(module, os.path.join(self.folder, "missing"))
        self.assertEqual(missing.code, 2)
        self.assertIn("cannot read", missing.stderr)

    def test_custom_rules(self) -> None:
        result = run(example("custom_rules"))
        self.assertEqual(result.code, 0)
        lines = result.stdout.splitlines()
        with rustleaks.Engine() as engine:
            built_in = len(engine.rules())
        self.assertEqual(
            lines,
            [
                f"{built_in + 1} rules",
                "line 1: internal-ticket-token ('internal',)",
                "['internal-ticket-token']",
                "secret at bytes 14 to 18",
                "ConfigError: kind rule_selection",
            ],
        )

    def test_scan_tree(self) -> None:
        module = example("scan_tree")
        self.write("a/app.env", key_line())
        self.write("a/b/notes.txt", b"nothing here\n")
        self.write("c.env", b"first = 1\n" + key_line())
        self.write(".git/config", key_line())
        result = run(module, self.folder)
        self.assertEqual(result.code, 1)
        self.assertEqual(
            sorted(result.stdout.splitlines()),
            sorted(
                [
                    f"{os.path.join(self.folder, 'a', 'app.env')}:1:12: aws-access-token",
                    f"{os.path.join(self.folder, 'c.env')}:2:13: aws-access-token",
                ]
            ),
        )
        self.assertIn("3 files, 2 findings, 0 not scanned", result.stderr)
        self.assert_no_secret(result)
        self.assertEqual(run(module, os.path.join(self.folder, "a", "b")).code, 0)
        self.assertEqual(run(module, os.path.join(self.folder, "missing")).code, 2)

    def test_scan_tree_reports_files_over_the_limit(self) -> None:
        module = example("scan_tree")
        self.write("small.txt", b"x\n")
        self.write("large.txt", b"x" * 2_000)
        engine_class = rustleaks.Engine
        module.rustleaks = types.SimpleNamespace(
            **{name: getattr(rustleaks, name) for name in rustleaks.__all__}
        )
        module.rustleaks.Engine = lambda: engine_class(max_input_bytes=1_000)
        result = run(module, self.folder)
        self.assertEqual(result.code, 2)
        self.assertIn("large.txt: not scanned: 2000 bytes is more than the limit of 1000", result.stderr)
        self.assertIn("2 files, 0 findings, 1 not scanned", result.stderr)

    def test_untrusted_input(self) -> None:
        module = example("untrusted_input")
        # The allow comment does not hide the finding.
        hidden = key_line().rstrip(b"\n") + b"  # rustleaks:allow\n"
        result = run(module, self.write("upload.txt", hidden))
        self.assertEqual((result.code, result.stdout), (1, "line 1: aws-access-token\n"))
        # The count depends on the built-in rules; the scan made at least
        # the one record that it reports.
        self.assertRegex(result.stderr, r"\Afinding records used: [1-9][0-9]*\n\Z")
        self.assertEqual(run(module, "-", stdin=b"hello\n").code, 0)
        too_long = run(module, self.write("long.txt", b"x" * (module.MAX_INPUT_BYTES + 1)))
        self.assertEqual(too_long.code, 2)
        self.assertIn("rejected", too_long.stderr)
        many = run(module, "-", stdin=key_line() * 1_001)
        self.assertEqual(many.code, 3)
        self.assertEqual(many.stderr, "incomplete: the finding_records budget ran out\n")
        self.assert_no_secret(many)

    def test_async_scan(self) -> None:
        module = example("async_scan")
        found = self.write("found.env", key_line())
        clean = self.write("clean.txt", b"name = value\n")
        result = run(module, found, clean)
        self.assertEqual((result.code, result.stdout), (1, f"{found}:1:12: aws-access-token\n"))
        self.assertEqual(run(module, clean).code, 0)
        missing = run(module, clean, os.path.join(self.folder, "missing"))
        self.assertEqual(missing.code, 2)
        self.assertIn("not scanned", missing.stderr)

    def test_async_scan_deadline(self) -> None:
        module = example("async_scan")
        # A deadline of 0 passes at the first wait, before any scan ends.
        module.DEADLINE = 0
        result = run(module, self.write("found.env", key_line()))
        self.assertEqual((result.code, result.stdout), (2, ""))
        self.assertEqual(result.stderr, "the deadline of 0 seconds passed\n")

    def test_async_scan_cancels_the_scan_with_its_task(self) -> None:
        module = example("async_scan")
        tokens: list[rustleaks.CancelToken] = []

        class Token(rustleaks.CancelToken):
            def __init__(self) -> None:
                super().__init__()
                tokens.append(self)

        names = {name: getattr(rustleaks, name) for name in rustleaks.__all__}
        module.rustleaks = types.SimpleNamespace(**{**names, "CancelToken": Token})
        engine = support.slow_engine()
        self.addCleanup(engine.close)
        data = support.slow_input(engine)

        async def cancel_while_scanning() -> None:
            task = asyncio.create_task(module.scan(engine, data))
            limit = time.monotonic() + 120
            while engine._in_flight == 0 and not task.done():
                self.assertLess(time.monotonic(), limit, "the scan did not start")
                await asyncio.sleep(0.001)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        asyncio.run(cancel_while_scanning())
        self.assertEqual(len(tokens), 1)
        self.assertTrue(tokens[0].cancelled)
        # close() waits for the scan, which stops because its token is set.
        engine.close()
        self.assertEqual(engine._in_flight, 0)

    def test_safe_logging(self) -> None:
        module = example("safe_logging")
        path = self.write("app.env", key_line())
        result = run(module, path)
        self.assertEqual(result.code, 1)
        self.assertEqual(
            result.stdout,
            "WARNING secret found: {'rule': 'aws-access-token', 'path': "
            f"{path!r}, 'line': 1, 'column': 12}}\n",
        )
        self.assert_no_secret(result)
        clean_path = self.write("clean.txt", b"name = value\n")
        clean = run(module, clean_path)
        self.assertEqual((clean.code, clean.stdout), (0, f"INFO no secrets in {clean_path}\n"))


if __name__ == "__main__":
    unittest.main()
