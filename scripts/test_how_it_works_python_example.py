#!/usr/bin/env python3
"""Tests that the Python example of docs/how-it-works.md runs and prints what the page says.

The page shows, in one fenced `python` block, how a program imports
verifiers/python/verify.py and verifies fixtures in-process, says the script is
run with python3 from the repository root, and gives what it prints in the
`text` block after it. A reader copies that block, so a name in it that
verify.py no longer offers, or an output the verifier no longer gives, is found
here and not by them. These tests take the block from the page and check that:

  - the page holds exactly one fenced `python` block, with a `text` block of
    the output it prints after it, and says from which folder it is run;
  - saved as a .py file outside the repository and run with python3 from the
    repository root, the block exits 0, writes nothing to stderr and prints
    the lines of that `text` block;
  - each line it prints names a fixture under fixtures/ and gives the verdict,
    and the reject category, that fixture's `expected` pins;
  - a page without a `python` block, with two, or with no `text` block after
    it, is refused.

Running the block needs the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
these tests; the tests that run it are skipped without them. The tests that
read the page are not.

Usage:
    python3 scripts/test_how_it_works_python_example.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_doc_links as links  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
DOC = REPO_ROOT / "docs" / "how-it-works.md"
FIXTURES = REPO_ROOT / "fixtures"
MISSING = [name for name in ("cryptography", "dilithium_py") if importlib.util.find_spec(name) is None]
NEEDS_DEPENDENCIES = unittest.skipIf(
    MISSING, f"the Python verifier's dependencies are not installed: {', '.join(MISSING)}"
)

# The folder the page says the example is run from, as the page words it; the
# tests run the example from REPO_ROOT.
RUN_FROM = "run with `python3` from the repository root"
# A line the example prints: `<fixture name> ACCEPT` or `<fixture name> REJECT <category>: <reason>`.
VERDICT_LINE = re.compile(r"^(\S+) (?:(ACCEPT)|(REJECT) ([A-Z_]+): (.+))$")


def fenced_blocks(page: str) -> list[tuple[str, str]]:
    """The (info string, body) of each fenced block of Markdown `page`, in order."""
    blocks = []
    for match in links.FENCED_BLOCK.finditer(page):
        lines = match.group(0).splitlines()
        info = lines[0].strip().lstrip("`~").strip()
        blocks.append((info, "".join(f"{line}\n" for line in lines[1:-1])))
    return blocks


def python_example(page: str) -> tuple[str, str]:
    """The code of the one `python` block of `page` and the `text` block that follows it.

    Raises an AssertionError when the page holds no `python` block, more than
    one, or no `text` block directly after it.
    """
    blocks = fenced_blocks(page)
    found = [index for index, (info, _) in enumerate(blocks) if info == "python"]
    if len(found) != 1:
        raise AssertionError(f"the page holds {len(found)} fenced python blocks, not exactly one")
    following = blocks[found[0] + 1 : found[0] + 2]
    if not following or following[0][0] != "text":
        raise AssertionError("the fenced python block is not followed by a text block of what it prints")
    return blocks[found[0]][1], following[0][1]


def run_example(code: str) -> subprocess.CompletedProcess[str]:
    """Run `code` with python3 from the repository root, saved as a .py file outside it."""
    environment = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"}
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "example.py"
        script.write_text(code, encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(script)],
            cwd=REPO_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=300,
        )


def report(proc: subprocess.CompletedProcess[str]) -> str:
    return f"exit {proc.returncode}\nstdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-2000:]}"


class HowItWorksPythonExampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.page = DOC.read_text(encoding="utf-8")

    def test_page_holds_one_python_block_and_the_output_it_prints(self) -> None:
        code, printed = python_example(self.page)
        self.assertIn("verify_fixture", code)
        self.assertIn("fixtures/", code)
        self.assertNotEqual(printed.strip(), "", "the text block after the python block is empty")

    def test_page_says_from_which_folder_the_example_is_run(self) -> None:
        self.assertIn(RUN_FROM, " ".join(self.page.split()))

    @NEEDS_DEPENDENCIES
    def test_example_exits_zero_and_prints_what_the_page_says(self) -> None:
        code, printed = python_example(self.page)
        proc = run_example(code)
        self.assertEqual(proc.returncode, 0, report(proc))
        self.assertEqual(proc.stderr, "", report(proc))
        self.assertEqual(proc.stdout, printed, report(proc))

    @NEEDS_DEPENDENCIES
    def test_printed_verdicts_are_the_ones_the_fixtures_pin(self) -> None:
        code, _ = python_example(self.page)
        proc = run_example(code)
        lines = proc.stdout.splitlines()
        self.assertTrue(lines, report(proc))
        for line in lines:
            with self.subTest(line=line):
                match = VERDICT_LINE.match(line)
                self.assertIsNotNone(match, f"not a verdict line: {line!r}")
                fixture = FIXTURES / f"{match.group(1)}.json"
                self.assertTrue(fixture.is_file(), f"{fixture} is not a fixture")
                expected = json.loads(fixture.read_text(encoding="utf-8"))["expected"]
                self.assertEqual(match.group(2) or match.group(3), expected["verifyResult"])
                self.assertEqual(match.group(4), expected.get("rejectCategory"))

    def test_a_page_without_one_python_block_and_its_output_is_refused(self) -> None:
        python = "```python\nprint('ACCEPT')\n```\n"
        printed = "```text\nACCEPT\n```\n"
        self.assertEqual(python_example(f"{python}\nprints:\n\n{printed}"), ("print('ACCEPT')\n", "ACCEPT\n"))
        refused = {
            "no block": "A page.\n",
            "a js block only": f"```js\nconsole.log('ACCEPT')\n```\n\n{printed}",
            "a python code span only": "Run `python3 example.py`.\n",
            "two python blocks": f"{python}\n{printed}\n{python}\n{printed}",
            "no text block after it": python,
            "a block of another kind after it": f"{python}\n```js\n1\n```\n\n{printed}",
        }
        for name, page in refused.items():
            with self.subTest(page=name):
                with self.assertRaises(AssertionError):
                    python_example(page)

    @NEEDS_DEPENDENCIES
    def test_an_example_that_fails_or_prints_something_else_is_noticed(self) -> None:
        code, printed = python_example(self.page)
        raising = run_example(code.replace("verify_fixture", "verify_no_such_name"))
        self.assertNotEqual(raising.returncode, 0, report(raising))
        other = run_example(code.replace("cgt-compact-expired", "cgt-compact-bad-signature"))
        self.assertEqual(other.returncode, 0, report(other))
        self.assertNotEqual(other.stdout, printed, report(other))


if __name__ == "__main__":
    unittest.main()
