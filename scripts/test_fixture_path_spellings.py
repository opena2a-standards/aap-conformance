#!/usr/bin/env python3
"""Tests that both reference verifiers print the same lines however the path of one fixture folder is spelled.

README.md says the two verifiers print the same lines. Each line that names a
fixture holds the path as the verifier joined it, and Node and Python join and
normalise paths differently. scripts/test_fixture_folder_path_names.py varies
the folder's name; this file keeps one folder and varies how its path is typed
(SPELLINGS): the plain name, a trailing slash, a leading ./, the absolute path,
and a path that reaches the folder through a .. segment.

A few fixtures of different kinds are copied into fixtures/ inside a temporary
folder, and both verifiers are run from that temporary folder, once for each
spelling. For each spelling the tests check that:

  - both verifiers exit with the same code;
  - each prints the summary line, and as many PASS entries, as it does for the
    plain name;
  - the two standard outputs are the same line for line.

The last does not hold today for a .. segment that follows a folder name, so
that one assertion is marked as an expected failure; the comment on it quotes
the two lines. A further test shows that the path is all that differs there.
When the verifiers are made to agree, that test is reported as an unexpected
success, which fails the run: remove the mark then.

Only the temporary folder is written to; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_fixture_path_spellings.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from itertools import zip_longest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
VERIFIERS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
# One fixture of each token type, and the general and hybrid forms; both verdicts.
COPIED = (
    "ait-compact-valid.json",
    "bac-compact-expired.json",
    "cgt-general-valid.json",
    "cgt-hybrid-missing-mldsa65.json",
    "da-compact-scope-superset.json",
)

PLAIN = "plain name"
TRAILING_SLASH = "trailing slash"
LEADING_DOT = "leading ./"
ABSOLUTE = "absolute path"
DOT_DOT = ".. segment"
# The argument for each spelling, given from the temporary folder. The absolute
# path is known only once that folder is made.
SPELLINGS = {
    PLAIN: "fixtures",
    TRAILING_SLASH: "fixtures/",
    LEADING_DOT: "./fixtures",
    ABSOLUTE: None,
    DOT_DOT: "other/../fixtures",
}


def first_difference(node: str, python: str) -> str | None:
    """The first line at which the two outputs differ, described, or None when they are the same."""
    pairs = zip_longest(node.split("\n"), python.split("\n"))
    for number, (node_line, python_line) in enumerate(pairs, 1):
        if node_line != python_line:
            return f"line {number} differs:\n  node:   {node_line!r}\n  python: {python_line!r}"
    return None


class FixturePathSpellingsTest(unittest.TestCase):
    arguments: dict[str, str]
    codes: dict[tuple[str, str], int]
    stdout: dict[tuple[str, str], str]
    reports: dict[tuple[str, str], str]

    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-fixture-path-spellings-")
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "fixtures").mkdir()
        (root / "other").mkdir()
        for name in COPIED:
            shutil.copyfile(FIXTURES / name, root / "fixtures" / name)

        cls.arguments = {
            spelling: str(root / "fixtures") if argument is None else argument
            for spelling, argument in SPELLINGS.items()
        }
        for spelling, argument in cls.arguments.items():
            if not os.path.samefile(root / argument, root / "fixtures"):
                raise AssertionError(f"{spelling}: {argument} is not the folder of the plain name")

        cls.codes, cls.stdout, cls.reports = {}, {}, {}
        for spelling, argument in cls.arguments.items():
            for verifier, command in VERIFIERS.items():
                # Bytes, decoded here: text mode would turn a "\r\n" into "\n" and hide it.
                run = subprocess.run(
                    [*command, argument],
                    cwd=root,
                    # No bytecode, so that Python writes no __pycache__ in the repository.
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                    capture_output=True,
                    timeout=300,
                )
                key = verifier, spelling
                cls.codes[key] = run.returncode
                cls.stdout[key] = run.stdout.decode("utf-8")
                stderr = run.stderr.decode("utf-8", "backslashreplace")
                cls.reports[key] = f"exit {run.returncode}\nstdout:\n{cls.stdout[key]}\nstderr:\n{stderr}"

    def summary_lines(self, verifier: str, spelling: str) -> list[str]:
        return [line for line in self.stdout[verifier, spelling].split("\n") if line.startswith("summary:")]

    def pass_count(self, verifier: str, spelling: str) -> int:
        return sum(line.startswith("PASS  ") for line in self.stdout[verifier, spelling].split("\n"))

    def check_same_lines(self, spelling: str) -> None:
        difference = first_difference(self.stdout["node", spelling], self.stdout["python", spelling])
        self.assertIsNone(difference, f"{self.arguments[spelling]}: {difference}")

    def test_plain_name_passes_every_copied_fixture(self) -> None:
        total = len(COPIED)
        for verifier in VERIFIERS:
            with self.subTest(verifier=verifier):
                report = self.reports[verifier, PLAIN]
                self.assertEqual(self.codes[verifier, PLAIN], 0, report)
                self.assertEqual(
                    self.summary_lines(verifier, PLAIN), [f"summary: {total} pass, 0 fail ({total} fixtures)"], report
                )
                self.assertEqual(self.pass_count(verifier, PLAIN), total, report)

    def test_every_spelling_gives_the_same_exit_code(self) -> None:
        for spelling in SPELLINGS:
            with self.subTest(spelling=spelling):
                self.assertEqual(
                    self.codes["node", spelling],
                    self.codes["python", spelling],
                    f"node: {self.reports['node', spelling]}\npython: {self.reports['python', spelling]}",
                )

    def test_every_spelling_gives_the_summary_line_of_the_plain_name(self) -> None:
        for spelling in SPELLINGS:
            for verifier in VERIFIERS:
                with self.subTest(spelling=spelling, verifier=verifier):
                    self.assertEqual(
                        self.summary_lines(verifier, spelling),
                        self.summary_lines(verifier, PLAIN),
                        self.reports[verifier, spelling],
                    )

    def test_every_spelling_gives_as_many_pass_entries_as_the_plain_name(self) -> None:
        for spelling in SPELLINGS:
            for verifier in VERIFIERS:
                with self.subTest(spelling=spelling, verifier=verifier):
                    self.assertEqual(
                        self.pass_count(verifier, spelling),
                        self.pass_count(verifier, PLAIN),
                        self.reports[verifier, spelling],
                    )

    def test_same_lines_for_the_plain_name(self) -> None:
        self.check_same_lines(PLAIN)

    def test_same_lines_for_a_trailing_slash(self) -> None:
        self.check_same_lines(TRAILING_SLASH)

    def test_same_lines_for_a_leading_dot(self) -> None:
        self.check_same_lines(LEADING_DOT)

    def test_same_lines_for_the_absolute_path(self) -> None:
        self.check_same_lines(ABSOLUTE)

    # Node's path.join resolves a .. segment that follows a folder name;
    # Python's pathlib keeps it. Given other/../fixtures, the first lines are:
    #   node:   PASS  fixtures/ait-compact-valid.json  [ait]
    #   python: PASS  other/../fixtures/ait-compact-valid.json  [ait]
    @unittest.expectedFailure
    def test_same_lines_for_a_dot_dot_segment(self) -> None:
        self.check_same_lines(DOT_DOT)

    def test_only_the_path_differs_for_a_dot_dot_segment(self) -> None:
        """Holds whichever of the two forms the verifiers come to agree on."""
        node, python = (
            self.stdout[verifier, DOT_DOT].replace(f"  {self.arguments[DOT_DOT]}/", f"  {self.arguments[PLAIN]}/")
            for verifier in ("node", "python")
        )
        self.assertIsNone(first_difference(node, python))


if __name__ == "__main__":
    unittest.main()
