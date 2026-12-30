#!/usr/bin/env python3
"""Tests of both reference verifiers on a fixture folder that is missing, and on one that is empty.

scripts/test_stray_file_in_fixture_folder.py covers a copy of fixtures/ that
picked up a stray non-fixture entry. These tests cover the two other folder
mistakes an integrator makes: a mistyped folder path, and a folder with no
fixtures in it. A verifier that exits 0 on a mistyped path lets a pipeline pass
with nothing verified, and two verifiers that answer an empty folder differently
give two answers for the same copy.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are run the way the repository's check runs them,
each from its own folder (`cd verifiers/node && node verify.mjs <folder>`,
`cd verifiers/python && python3 verify.py <folder>`), and the tests check that:

  - missing folder: given a name inside a fresh temporary folder that does not
    exist, each verifier exits nonzero and prints no PASS entry on its standard
    output;
  - empty folder: given a fresh, empty temporary folder, the two verifiers give
    the same exit code and the same summary lines (none from either counts as
    the same). Whether an empty folder is a pass or a failure is not asserted
    here: the owner has not said which it is, so only the agreement is pinned.

The control is the committed fixtures/ folder: each verifier exits 0 over it and
prints a PASS entry, so a nonzero exit over the missing folder comes from the
folder and not from a verifier that cannot start.

Every folder the tests make is a temporary one; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_fixture_folder_edge.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
NODE_VERIFY = REPO_ROOT / "verifiers/node/verify.mjs"
PYTHON_VERIFY = REPO_ROOT / "verifiers/python/verify.py"
# Each verifier as the check runs it: the interpreter and the script it is started with.
VERIFIERS = {
    "node": ("node", NODE_VERIFY),
    "python": (sys.executable, PYTHON_VERIFY),
}


def run_verifier(verifier: str, folder: Path) -> subprocess.CompletedProcess[str]:
    """Runs one verifier over `folder` from the verifier's own folder, as the check does."""
    interpreter, script = VERIFIERS[verifier]
    return subprocess.run(
        [interpreter, script.name, str(folder)],
        cwd=script.parent,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )


def run_both(folder: Path) -> dict[str, subprocess.CompletedProcess[str]]:
    return {verifier: run_verifier(verifier, folder) for verifier in VERIFIERS}


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-2000:]}\nstderr:\n{run.stderr[-2000:]}"


def pass_entries(run: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in run.stdout.splitlines() if line.startswith("PASS")]


def summary_lines(run: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in run.stdout.splitlines() if line.startswith("summary:")]


class FixtureFolderEdgeTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-folder-edge-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.assertNotIn(REPO_ROOT, [self.tmp, *self.tmp.parents], "the temporary folder is inside the repository")

    def test_committed_fixtures_control(self) -> None:
        # The control: each verifier starts and passes the committed fixtures,
        # so what the other tests see comes from the folder they name.
        for verifier, run in run_both(FIXTURES).items():
            with self.subTest(verifier=verifier):
                self.assertEqual(run.returncode, 0, report(run))
                self.assertNotEqual(pass_entries(run), [], report(run))

    def test_missing_folder_exits_nonzero_and_prints_no_pass(self) -> None:
        missing = self.tmp / "no-such-fixtures"
        self.assertFalse(missing.exists())
        runs = run_both(missing)
        self.assertFalse(missing.exists(), "a verifier created the missing folder")
        for verifier, run in runs.items():
            with self.subTest(verifier=verifier):
                self.assertNotEqual(run.returncode, 0, report(run))
                self.assertEqual(pass_entries(run), [], report(run))

    def test_empty_folder_gives_the_same_exit_code_and_summary(self) -> None:
        empty = self.tmp / "empty"
        empty.mkdir()
        runs = run_both(empty)
        self.assertEqual(list(empty.iterdir()), [], "a verifier wrote into the empty folder")
        node, python = runs["node"], runs["python"]
        both = f"node: {report(node)}\npython: {report(python)}"
        # Only the agreement: neither the exit code nor the summary is compared with a fixed value.
        self.assertEqual(node.returncode, python.returncode, f"the exit codes differ\n{both}")
        self.assertEqual(summary_lines(node), summary_lines(python), f"the summary lines differ\n{both}")


if __name__ == "__main__":
    unittest.main()
