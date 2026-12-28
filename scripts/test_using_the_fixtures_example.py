#!/usr/bin/env python3
"""Tests that the example of docs/using-the-fixtures.md runs and really compares.

The page shows, in one fenced `python` block, a script that walks fixtures/,
calls `my_verifier`, the function a reader replaces with their own verifier,
and compares each verdict and reject category with the fixture's `expected`.
These tests take the block from the page and run it with python3 from the
repository root, and check that:

  - the page holds exactly one fenced `python` block, which defines
    `my_verifier` once, and names that function in its prose;
  - as printed, the block exits 0, reports no mismatch and counts every
    fixture;
  - with `my_verifier` swapped for one that accepts every token, it exits 1
    and names exactly the fixtures that expect a REJECT;
  - with `my_verifier` swapped for one that gives the right verdict but the
    wrong reject category, it exits 1 and names those same fixtures;
  - run from a folder without fixtures, it exits nonzero instead of reporting
    that nothing differs.

Running the block needs the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
these tests; the tests that run it are skipped without them.

Usage:
    python3 scripts/test_using_the_fixtures_example.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_how_it_works_python_example as example  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
DOC = REPO_ROOT / "docs" / "using-the-fixtures.md"
FIXTURES = REPO_ROOT / "fixtures"
# The function of the example that stands for the reader's own verifier.
MARKED = "my_verifier"
# A line the example prints for a fixture that disagrees.
MISMATCH_LINE = re.compile(r"^MISMATCH (\S+): ", re.MULTILINE)

ACCEPTS_EVERY_TOKEN = f"def {MARKED}(fixture):\n    return True, None\n"
WRONG_CATEGORY = (
    f"def {MARKED}(fixture):\n"
    "    accepted = verify_fixture(fixture).accepted\n"
    "    return accepted, None if accepted else 'NOT_A_CATEGORY'\n"
)


def python_block(page: str) -> str:
    """The code of the one fenced `python` block of Markdown `page`."""
    blocks = [body for info, body in example.fenced_blocks(page) if info == "python"]
    if len(blocks) != 1:
        raise AssertionError(f"the page holds {len(blocks)} fenced python blocks, not exactly one")
    return blocks[0]


def swap_marked_function(code: str, replacement: str) -> str:
    """`code` with its one top-level definition of MARKED replaced by `replacement`."""
    found = [node for node in ast.parse(code).body if isinstance(node, ast.FunctionDef) and node.name == MARKED]
    if len(found) != 1:
        raise AssertionError(f"the example defines {MARKED} {len(found)} times, not exactly once")
    lines = code.splitlines(keepends=True)
    return "".join(lines[: found[0].lineno - 1]) + replacement + "".join(lines[found[0].end_lineno :])


def mismatched(proc: subprocess.CompletedProcess[str]) -> list[str]:
    """The file name of each fixture the example's output names as a mismatch, in order."""
    return [Path(path).name for path in MISMATCH_LINE.findall(proc.stdout)]


class UsingTheFixturesExampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.page = DOC.read_text(encoding="utf-8")
        cls.code = python_block(cls.page)
        cls.fixtures = sorted(FIXTURES.glob("*.json"))
        cls.rejects = [
            path.name
            for path in cls.fixtures
            if json.loads(path.read_text(encoding="utf-8"))["expected"]["verifyResult"] == "REJECT"
        ]

    def test_page_names_the_function_the_reader_replaces(self) -> None:
        self.assertIn(f"Replace `{MARKED}`", self.page)
        self.assertNotEqual(swap_marked_function(self.code, ACCEPTS_EVERY_TOKEN), self.code)

    @example.NEEDS_DEPENDENCIES
    def test_example_as_printed_exits_zero_with_no_mismatch(self) -> None:
        proc = example.run_example(self.code)
        self.assertEqual(proc.returncode, 0, example.report(proc))
        self.assertEqual(proc.stderr, "", example.report(proc))
        self.assertEqual(proc.stdout, f"{len(self.fixtures)} fixtures, 0 mismatches\n", example.report(proc))

    @example.NEEDS_DEPENDENCIES
    def test_a_verifier_that_accepts_every_token_is_reported(self) -> None:
        proc = example.run_example(swap_marked_function(self.code, ACCEPTS_EVERY_TOKEN))
        self.assertEqual(proc.returncode, 1, example.report(proc))
        self.assertTrue(self.rejects, "no fixture expects a REJECT")
        self.assertEqual(mismatched(proc), self.rejects, example.report(proc))

    @example.NEEDS_DEPENDENCIES
    def test_a_verifier_that_rejects_for_another_category_is_reported(self) -> None:
        proc = example.run_example(swap_marked_function(self.code, WRONG_CATEGORY))
        self.assertEqual(proc.returncode, 1, example.report(proc))
        self.assertEqual(mismatched(proc), self.rejects, example.report(proc))

    def test_a_folder_without_fixtures_is_not_a_pass(self) -> None:
        # The reader's version need not import verify.py, so the import is dropped too.
        code = swap_marked_function(self.code, ACCEPTS_EVERY_TOKEN).replace("from verify import verify_fixture\n", "")
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, "-c", code], cwd=tmp, capture_output=True, text=True, encoding="utf-8", timeout=60
            )
        self.assertNotEqual(proc.returncode, 0, example.report(proc))
        self.assertIn("no fixtures found", proc.stderr, example.report(proc))

    def test_a_page_without_exactly_one_python_block_is_refused(self) -> None:
        block = "```python\nprint(1)\n```\n"
        self.assertEqual(python_block(block), "print(1)\n")
        for page in ("A page.\n", "```js\n1\n```\n", f"{block}\n{block}"):
            with self.subTest(page=page):
                with self.assertRaises(AssertionError):
                    python_block(page)


if __name__ == "__main__":
    unittest.main()
