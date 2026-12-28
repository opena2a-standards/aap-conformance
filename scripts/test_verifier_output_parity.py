#!/usr/bin/env python3
"""Tests that the two reference verifiers print the same lines over the fixture set.

README.md says so of a passing run. Both command-line programs are run from the
repository root on fixtures/, and these tests check that each exits 0, that
their standard outputs are the same line for line, and that the summary line
counts every *.json file in fixtures/.

scripts/parity/parity.py compares the gate, verdict and reject category it
parses from each report; it does not compare the wording, the order or the
summary, which these tests hold.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_verifier_output_parity.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import re
import subprocess
import sys
import unittest
from itertools import zip_longest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
COMMANDS = {
    "node": ["node", "verifiers/node/verify.mjs", "fixtures"],
    "python": [sys.executable, "verifiers/python/verify.py", "fixtures"],
}
SUMMARY_RE = re.compile(r"summary: [0-9]+ pass, [0-9]+ fail \(([0-9]+) fixtures\)")


def first_difference(node: str, python: str) -> str | None:
    """The first line at which the two outputs differ, described, or None when they are the same."""
    pairs = zip_longest(node.split("\n"), python.split("\n"))
    for number, (node_line, python_line) in enumerate(pairs, 1):
        if node_line != python_line:
            shown = ["(no such line)" if line is None else repr(line) for line in (node_line, python_line)]
            return f"line {number} differs:\n  node:   {shown[0]}\n  python: {shown[1]}"
    return None


class VerifierOutputParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Bytes, decoded here: text mode would turn a "\r\n" into "\n" and hide it.
        cls.runs = {
            name: subprocess.run(command, cwd=REPO_ROOT, capture_output=True, timeout=300)
            for name, command in COMMANDS.items()
        }
        cls.stdout = {name: run.stdout.decode("utf-8") for name, run in cls.runs.items()}

    def test_both_verifiers_exit_0(self) -> None:
        for name, run in self.runs.items():
            with self.subTest(verifier=name):
                stderr = run.stderr.decode("utf-8", "replace")
                self.assertEqual(run.returncode, 0, f"{self.stdout[name][-2000:]}{stderr[-2000:]}")

    def test_both_verifiers_print_the_same_lines(self) -> None:
        difference = first_difference(self.stdout["node"], self.stdout["python"])
        if difference is not None:
            self.fail(difference)

    def test_summary_counts_every_fixture(self) -> None:
        count = len(list(FIXTURES.glob("*.json")))
        self.assertNotEqual(count, 0, "fixtures/ holds no *.json file")
        for name, stdout in self.stdout.items():
            with self.subTest(verifier=name):
                last = stdout.rstrip("\n").split("\n")[-1]
                match = SUMMARY_RE.fullmatch(last)
                self.assertIsNotNone(match, f"the last line is not a summary line: {last!r}")
                self.assertEqual(int(match[1]), count)


class FirstDifferenceTest(unittest.TestCase):
    def test_same_text_has_no_difference(self) -> None:
        self.assertIsNone(first_difference("a\nb\n", "a\nb\n"))

    def test_reports_the_first_differing_line(self) -> None:
        self.assertEqual(
            first_difference("a\nb\nc\n", "a\nB\nC\n"), "line 2 differs:\n  node:   'b'\n  python: 'B'"
        )

    def test_reports_a_line_only_one_output_has(self) -> None:
        self.assertEqual(
            first_difference("a\n", "a"), "line 2 differs:\n  node:   ''\n  python: (no such line)"
        )


if __name__ == "__main__":
    unittest.main()
