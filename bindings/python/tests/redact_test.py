"""Tests of redact_text: its arguments, str input and the masking rules.

The shared corpus checks it on the findings of real scans; these tests
build findings by hand.
"""

from __future__ import annotations

import dataclasses
import unittest

import rustleaks


def finding(
    secret_range: range | None = None,
    start_line: int = 1,
    start_column: int = 0,
    end_line: int | None = None,
    end_column: int = 0,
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
        start_column=start_column,
        end_column=end_column,
        last_line=start_line if end_line is None else end_line,
        last_column=end_column,
        secret_range=secret_range,
        match_range=secret_range,
        entropy=0.0,
        path=None,
        fingerprint=f":synthetic:{start_line}",
    )


def exact(start: int, end: int) -> rustleaks.Finding:
    return finding(range(start, end), 1, start + 1, 1, end)


def located(start_line: int, start_column: int, end_line: int, end_column: int) -> rustleaks.Finding:
    return finding(None, start_line, start_column, end_line, end_column)


class RedactTextTest(unittest.TestCase):
    def test_masking(self) -> None:
        long_after_short = b"k=AAAA123456BBBB12345678901234567890123456\n"
        cases = [
            ("no findings", b"abc\n", [], 100, b"abc\n"),
            ("one range", b"key ABCDEF end", [exact(4, 10)], 100, b"key REDACTED end"),
            ("percent 1", b"key ABCDEF end", [exact(4, 10)], 1, b"key ABCDEF... end"),
            ("2.5 rounds to 2", b"ABCDE", [exact(0, 5)], 50, b"AB..."),
            ("3.5 rounds to 4", b"ABCDEFG", [exact(0, 7)], 50, b"ABCD..."),
            ("touching", b"aaBBCCdd", [exact(4, 6), exact(2, 4)], 100, b"aaREDACTEDdd"),
            ("short before long", long_after_short, [exact(12, 42), exact(2, 12)], 50, b"k=AAAA1...\n"),
            ("partly overlapping", b"xFRONT123456BACKx", [exact(1, 12), exact(6, 16)], 50, b"xFRONT...x"),
            ("same start", b"aaBBCCdd", [exact(2, 6), exact(2, 4)], 50, b"aa...dd"),
            ("empty range", b"abcd", [exact(2, 2)], 100, b"abcd"),
            ("past the end", b"abcd", [exact(2, 40)], 100, b"abREDACTED"),
            ("outside", b"abcd", [exact(10, 20)], 100, b"abcd"),
            ("widened", "v=Séééééx".encode(), [exact(4, 12)], 100, b"v=SREDACTEDx"),
            ("whole characters kept", "v=Séééééx".encode(), [exact(2, 13)], 50, "v=Séé...x".encode()),
            ("location", b"v=ENCODED end", [located(1, 3, 1, 9)], 50, b"v=REDACTED end"),
            ("later line", b"first\nv=ENCODED end\r\n", [located(2, 4, 2, 10)], 50, b"first\nv=REDACTED end\r\n"),
            ("end column 0", b"first\nv=ENCODED", [located(2, 4, 2, 0)], 100, b"first\nv=REDACTED"),
            ("two lines", b"ab\ncd\nef", [located(1, 2, 2, 2)], 100, b"aREDACTEDd\nef"),
            ("range in a location", b"v=ENCODED end", [located(1, 3, 1, 9), exact(4, 6)], 50, b"v=REDACTED end"),
            ("outside the line", b"one\ntwo\nthree\n", [located(2, 40, 2, 50)], 50, b"one\nREDACTED\nthree\n"),
            ("lines", b"one\ntwo\nthree\n", [located(1, 0, 2, 0)], 100, b"REDACTED\nthree\n"),
            ("carriage return", b"one\r\ntwo", [located(1, 0, 1, 0)], 100, b"REDACTED\r\ntwo"),
            ("end line first", b"one\ntwo\n", [located(2, 0, 1, 0)], 100, b"one\nREDACTED\n"),
            ("line past the input", b"one\n", [located(3, 1, 3, 2)], 100, b"one\n"),
            ("empty line", b"one\n\ntwo", [located(2, 0, 2, 0)], 100, b"one\n\ntwo"),
            ("path only", b"one\n", [located(0, 0, 0, 0)], 100, b"one\n"),
        ]
        for name, text, findings, percent, want in cases:
            with self.subTest(name):
                # The message leaves the texts out, since they can hold secrets.
                self.assertTrue(rustleaks.redact_text(text, findings, percent) == want, "differs")

    def test_required_findings_are_masked(self) -> None:
        text = b"key=ABCD aux=WXYZ far"
        required = rustleaks.RequiredFinding(
            rule_id="helper",
            secret=b"",
            match=b"",
            line=b"",
            start_line=1,
            end_line=1,
            start_column=14,
            end_column=17,
            last_line=1,
            last_column=17,
            secret_range=range(13, 17),
            match_range=range(9, 17),
        )
        primary = dataclasses.replace(exact(4, 8), required=(required,))
        self.assertTrue(
            rustleaks.redact_text(text, [primary]) == b"key=REDACTED aux=REDACTED far", "differs"
        )
        self.assertTrue(
            rustleaks.redact_text(text, [primary], 50) == b"key=AB... aux=WX... far", "differs"
        )
        # A required finding without a range is masked in its location.
        located_helper = dataclasses.replace(required, secret_range=None)
        primary = dataclasses.replace(exact(4, 8), required=(located_helper,))
        self.assertTrue(
            rustleaks.redact_text(text, [primary], 50) == b"key=AB... aux=REDACTED far", "differs"
        )

    def test_default_percent_is_100(self) -> None:
        self.assertEqual(rustleaks.redact_text(b"abcd", [exact(1, 3)]), b"aREDACTEDd")

    def test_bytes_like_text_gives_bytes(self) -> None:
        for text in (bytearray(b"abcd"), memoryview(b"abcd")):
            with self.subTest(type(text).__name__):
                result = rustleaks.redact_text(text, (exact(1, 3),))
                self.assertIs(type(result), bytes)
                self.assertEqual(result, b"aREDACTEDd")

    def test_str_text_gives_str(self) -> None:
        # The secret range counts UTF-8 bytes: "é" takes two.
        result = rustleaks.redact_text("é=SECRET;", [exact(3, 9)])
        self.assertEqual(result, "é=REDACTED;")

    def test_str_masks_whole_characters(self) -> None:
        # "éé" is 4 bytes; 50 percent keeps 2, one whole "é". 75 percent
        # would keep 1 byte, half of a character, so it keeps none.
        self.assertEqual(rustleaks.redact_text("x=éé", [exact(2, 6)], 50), "x=é...")
        self.assertEqual(rustleaks.redact_text("x=éé", [exact(2, 6)], 75), "x=...")

    def test_str_with_a_lone_surrogate(self) -> None:
        with self.assertRaises(rustleaks.TextEncodingError) as caught:
            rustleaks.redact_text("ab\ud800", [])
        self.assertEqual((caught.exception.field, caught.exception.position), ("text", 2))

    def test_bad_arguments(self) -> None:
        bad = ((-1, ValueError), (0, ValueError), (101, ValueError), (True, TypeError), (50.0, TypeError))
        for percent, error in bad:
            with self.subTest(percent=percent), self.assertRaises(error):
                rustleaks.redact_text(b"abc", [], percent)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            rustleaks.redact_text(123, [])  # type: ignore[call-overload]


if __name__ == "__main__":
    unittest.main()
