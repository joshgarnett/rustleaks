"""Tests of redact_text: its arguments, str input and the masking rules.

The shared corpus checks it on the findings of real scans; these tests
build findings by hand.
"""

from __future__ import annotations

import unittest

import rustleaks


def finding(
    secret_range: range | None = None, start_line: int = 1, end_line: int | None = None
) -> rustleaks.Finding:
    return rustleaks.Finding(
        rule_id="synthetic",
        description="",
        tags=(),
        secret=b"",
        match=b"",
        line=b"",
        start_line=start_line,
        end_line=start_line if end_line is None else end_line,
        start_column=0,
        end_column=0,
        secret_range=secret_range,
        match_range=secret_range,
        entropy=0.0,
        path=None,
    )


class RedactTextTest(unittest.TestCase):
    def test_masking(self) -> None:
        cases = [
            ("no findings", b"abc\n", [], 100, b"abc\n"),
            ("one range", b"key ABCDEF end", [finding(range(4, 10))], 100, b"key REDACTED end"),
            ("percent 0", b"key ABCDEF end", [finding(range(4, 10))], 0, b"key ABCDEF... end"),
            ("2.5 rounds to 2", b"ABCDE", [finding(range(0, 5))], 50, b"AB..."),
            ("3.5 rounds to 4", b"ABCDEFG", [finding(range(0, 7))], 50, b"ABCD..."),
            ("touching", b"aaBBCCdd", [finding(range(4, 6)), finding(range(2, 4))], 100, b"aaREDACTEDdd"),
            ("overlapping", b"aaBBCCdd", [finding(range(2, 5)), finding(range(3, 6))], 50, b"aaBB...dd"),
            ("empty range", b"abcd", [finding(range(2, 2))], 100, b"abcd"),
            ("past the end", b"abcd", [finding(range(2, 40))], 100, b"abREDACTED"),
            ("lines", b"one\ntwo\nthree\n", [finding(None, 1, 2)], 100, b"REDACTED\nthree\n"),
            ("last line", b"one\ntwo", [finding(None, 2)], 100, b"one\nREDACTED"),
            ("line past the input", b"one\n", [finding(None, 3)], 100, b"one\n"),
            ("path only", b"one\n", [finding(None, 0)], 100, b"one\n"),
        ]
        for name, text, findings, percent, want in cases:
            with self.subTest(name):
                self.assertEqual(rustleaks.redact_text(text, findings, percent), want)

    def test_default_percent_is_100(self) -> None:
        self.assertEqual(rustleaks.redact_text(b"abcd", [finding(range(1, 3))]), b"aREDACTEDd")

    def test_bytes_like_text_gives_bytes(self) -> None:
        for text in (bytearray(b"abcd"), memoryview(b"abcd")):
            with self.subTest(type(text).__name__):
                result = rustleaks.redact_text(text, (finding(range(1, 3)),))
                self.assertIs(type(result), bytes)
                self.assertEqual(result, b"aREDACTEDd")

    def test_str_text_gives_str(self) -> None:
        # The secret range counts UTF-8 bytes: "é" takes two.
        result = rustleaks.redact_text("é=SECRET;", [finding(range(3, 9))])
        self.assertEqual(result, "é=REDACTED;")

    def test_str_mask_that_splits_a_character(self) -> None:
        # "éé" is 4 bytes; 50 percent keeps 2, one whole "é". 75 percent
        # keeps 1 byte, half of a character, which decodes as U+FFFD.
        self.assertEqual(rustleaks.redact_text("x=éé", [finding(range(2, 6))], 50), "x=é...")
        self.assertEqual(rustleaks.redact_text("x=éé", [finding(range(2, 6))], 75), "x=\ufffd...")

    def test_str_with_a_lone_surrogate(self) -> None:
        with self.assertRaises(rustleaks.TextEncodingError) as caught:
            rustleaks.redact_text("ab\ud800", [])
        self.assertEqual((caught.exception.field, caught.exception.position), ("text", 2))

    def test_bad_arguments(self) -> None:
        for percent, error in ((-1, ValueError), (101, ValueError), (True, TypeError), (50.0, TypeError)):
            with self.subTest(percent=percent), self.assertRaises(error):
                rustleaks.redact_text(b"abc", [], percent)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            rustleaks.redact_text(123, [])  # type: ignore[call-overload]


if __name__ == "__main__":
    unittest.main()
