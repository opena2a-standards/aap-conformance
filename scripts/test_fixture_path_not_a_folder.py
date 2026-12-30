#!/usr/bin/env python3
"""Tests that both reference verifiers agree when the path given is not a folder of fixtures.

scripts/test_fixture_folder_edge.py covers a fixture folder that is missing and
one that is empty. These tests cover three neighbouring ways of giving the path,
which a user who runs the suite on their own copy meets:

  - single file: the path names one fixture file, not a folder;
  - nested folder: the path names a folder whose fixtures sit only in a
    subfolder of it, one level down. The subfolder is tried under two names,
    because both verifiers look for a subfolder named `fixtures` and for no
    other;
  - no path: no argument is given, and the working directory is a fresh, empty
    temporary folder.

For each, the Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are run as separate programs, and the tests check
that the two give the same exit code, the same number of PASS entries, the same
number of FAIL entries and the same summary lines (none from either counts as
the same), and that neither exits 0 while it prints a FAIL entry. The file and
folder cases are run once with fixtures that pass and once with one that fails,
so that the last check has a FAIL entry to look at where the verifiers read the
fixtures.

Which behaviour is the designed one (reading the single file, looking in the
subfolder, falling back to a default folder) is not asserted: only the agreement
is pinned.

The control is the same fixture copies directly in the folder the path names:
each verifier passes the committed copy and fails the changed one. Two verifiers
that cannot start would agree on every case; the control fails for them.

Every input is a copy of a committed fixture in a temporary folder; fixtures/ is
only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_fixture_path_not_a_folder.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
# Each verifier: the interpreter and the script it is started with.
VERIFIERS = {
    "node": ("node", REPO_ROOT / "verifiers/node/verify.mjs"),
    "python": (sys.executable, REPO_ROOT / "verifiers/python/verify.py"),
}
# A fixture that must be accepted, and one that must be rejected.
VALID = "cgt-compact-valid.json"
EXPIRED = "cgt-compact-expired.json"

Runs = dict[str, subprocess.CompletedProcess[str]]


def run_both(*paths: Path, cwd: Path | None = None) -> Runs:
    """Runs each verifier with `paths` as its arguments, from `cwd` or, as the
    repository's check does, from the verifier's own folder."""
    return {
        verifier: subprocess.run(
            [interpreter, str(script), *map(str, paths)],
            cwd=cwd or script.parent,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
        )
        for verifier, (interpreter, script) in VERIFIERS.items()
    }


def report(runs: Runs) -> str:
    return "\n".join(
        f"{verifier}: exit {run.returncode}\nstdout:\n{run.stdout[-2000:]}\nstderr:\n{run.stderr[-2000:]}"
        for verifier, run in runs.items()
    )


def lines_starting(run: subprocess.CompletedProcess[str], prefix: str) -> list[str]:
    return [line for line in run.stdout.splitlines() if line.startswith(prefix)]


def copy_passing(folder: Path) -> Path:
    """Puts an unchanged copy of a must-accept fixture into `folder`."""
    return Path(shutil.copyfile(FIXTURES / VALID, folder / VALID))


def copy_failing(folder: Path) -> Path:
    """Puts a copy of a must-reject fixture into `folder` that expects ACCEPT, so it fails."""
    fixture = json.loads((FIXTURES / EXPIRED).read_text(encoding="utf-8"))
    fixture["expected"] = {"verifyResult": "ACCEPT"}
    copy = folder / EXPIRED
    copy.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
    return copy


class FixturePathNotAFolderTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-path-not-a-folder-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.assertNotIn(REPO_ROOT, [self.tmp, *self.tmp.parents], "the temporary folder is inside the repository")

    def assert_agree(self, runs: Runs) -> None:
        node, python = runs["node"], runs["python"]
        both = report(runs)
        self.assertEqual(node.returncode, python.returncode, f"the exit codes differ\n{both}")
        for entry in ("PASS", "FAIL"):
            self.assertEqual(
                len(lines_starting(node, entry)),
                len(lines_starting(python, entry)),
                f"the numbers of {entry} entries differ\n{both}",
            )
        self.assertEqual(
            lines_starting(node, "summary:"), lines_starting(python, "summary:"), f"the summary lines differ\n{both}"
        )
        for verifier, run in runs.items():
            if lines_starting(run, "FAIL"):
                self.assertNotEqual(run.returncode, 0, f"{verifier} exits 0 and prints a FAIL entry\n{both}")

    def test_flat_folder_control(self) -> None:
        # The control: each verifier starts, passes the committed copy and
        # fails the changed one, so the other tests compare real answers.
        copy_passing(self.tmp)
        copy_failing(self.tmp)
        runs = run_both(self.tmp)
        for verifier, run in runs.items():
            with self.subTest(verifier=verifier):
                self.assertEqual(len(lines_starting(run, "PASS")), 1, report(runs))
                self.assertEqual(len(lines_starting(run, "FAIL")), 1, report(runs))
        self.assert_agree(runs)

    def test_single_file_that_passes(self) -> None:
        self.assert_agree(run_both(copy_passing(self.tmp)))

    def test_single_file_that_fails(self) -> None:
        self.assert_agree(run_both(copy_failing(self.tmp)))

    def check_nested(self, subfolder: str) -> None:
        nested = self.tmp / subfolder
        nested.mkdir()
        copy_passing(nested)
        with self.subTest(subfolder=subfolder, fixtures="one that passes"):
            self.assert_agree(run_both(self.tmp))
        copy_failing(nested)
        with self.subTest(subfolder=subfolder, fixtures="one that passes, one that fails"):
            self.assert_agree(run_both(self.tmp))

    def test_nested_in_a_subfolder_named_fixtures(self) -> None:
        self.check_nested("fixtures")

    def test_nested_in_a_subfolder_with_another_name(self) -> None:
        self.check_nested("cgt")

    def test_no_path_in_an_empty_working_directory(self) -> None:
        runs = run_both(cwd=self.tmp)
        self.assertEqual(list(self.tmp.iterdir()), [], "a verifier wrote into the working directory")
        self.assert_agree(runs)


if __name__ == "__main__":
    unittest.main()
