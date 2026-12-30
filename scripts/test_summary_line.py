#!/usr/bin/env python3
"""Tests that both reference verifiers' summary line and exit code match the entries they print.

A CI job reads a verifier run by its exit code and its summary line. These tests
copy fixtures/ to a temporary folder, run the Node verifier
(verifiers/node/verify.mjs) and the Python verifier (verifiers/python/verify.py)
over the copy, and hold both to the PASS and FAIL entries printed above them:

  - test_unchanged_copy: every fixture passes. The exit code is 0, no FAIL entry
    is printed and the summary line counts N pass, 0 fail and N fixtures;
  - test_mixed_copy: the expected verdict of three fixtures is flipped, one that
    expects ACCEPT and two that expect REJECT. The exit code is not 0, the FAIL
    entries name those three files, the other N-3 files are PASS entries, and the
    summary line counts N-3 pass, 3 fail and N fixtures.

In both, the two verifiers print the same summary line. N is the number of *.json
files in the folder, counted on each run.

The flipped fixtures are the middle ones of each verdict's files in name order, so
that passing files come both before and after them: a result taken from only the
first or only the last file would not go unseen. Only `expected.verifyResult`
changes in a flipped copy.

scripts/test_expected_verdict_flipped.py covers a folder in which every fixture is
flipped.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_summary_line.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
# Each verifier's interpreter and script. As in the repository's check, a script
# is run by its name from its own folder.
VERIFIERS = {
    "node": ("node", REPO_ROOT / "verifiers/node/verify.mjs"),
    "python": (sys.executable, REPO_ROOT / "verifiers/python/verify.py"),
}
FLIPPED = {"ACCEPT": "REJECT", "REJECT": "ACCEPT"}
ENTRY_RE = re.compile(r"^(?:PASS|FAIL)  .*?([^/\\]+\.json)  ")


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-3000:]}\nstderr:\n{run.stderr[-2000:]}"


def entries(run: subprocess.CompletedProcess[str], status: str) -> list[str]:
    """The file name of each entry printed with `status`, sorted; the whole line where it names none."""
    lines = [line for line in run.stdout.splitlines() if line.startswith(status)]
    return sorted(match[1] if (match := ENTRY_RE.match(line)) else line for line in lines)


def summary_lines(run: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in run.stdout.splitlines() if line.startswith("summary:")]


class SummaryLineTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-summary-line-")
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "copy"
        shutil.copytree(FIXTURES, self.folder)
        self.names = sorted(path.name for path in self.folder.glob("*.json"))
        self.assertNotEqual(self.names, [], "the copy holds no *.json file")

    def flip_three(self) -> list[str]:
        """Flips the expected verdict of one ACCEPT and two REJECT fixtures of the copy; gives their names, sorted."""
        by_verdict: dict[str, list[str]] = {"ACCEPT": [], "REJECT": []}
        for name in self.names:
            fixture = json.loads((self.folder / name).read_text(encoding="utf-8"))
            by_verdict[fixture["expected"]["verifyResult"]].append(name)
        accepted, rejected = by_verdict["ACCEPT"], by_verdict["REJECT"]
        self.assertGreaterEqual(len(accepted), 1, "no fixture expects ACCEPT")
        self.assertGreaterEqual(len(rejected), 2, "fewer than two fixtures expect REJECT")
        middle = len(rejected) // 2
        chosen = sorted([accepted[len(accepted) // 2], *rejected[middle - 1 : middle + 1]])
        self.assertEqual(len(set(chosen)), 3, chosen)
        for name in chosen:
            path = self.folder / name
            fixture = json.loads(path.read_text(encoding="utf-8"))
            fixture["expected"]["verifyResult"] = FLIPPED[fixture["expected"]["verifyResult"]]
            path.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
        return chosen

    def check_runs(self, failing: list[str]) -> None:
        """Runs both verifiers over the copy, in which exactly the files `failing` are to fail."""
        passing = [name for name in self.names if name not in failing]
        total = len(self.names)
        runs = {
            verifier: subprocess.run(
                [interpreter, script.name, str(self.folder)],
                cwd=script.parent,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=300,
            )
            for verifier, (interpreter, script) in VERIFIERS.items()
        }
        for verifier, run in runs.items():
            with self.subTest(verifier=verifier, check="entries"):
                self.assertEqual(entries(run, "FAIL"), failing, report(run))
                self.assertEqual(entries(run, "PASS"), passing, report(run))
            with self.subTest(verifier=verifier, check="summary line"):
                self.assertEqual(
                    summary_lines(run),
                    [f"summary: {total - len(failing)} pass, {len(failing)} fail ({total} fixtures)"],
                    report(run),
                )
            with self.subTest(verifier=verifier, check="exit code"):
                if failing:
                    self.assertNotEqual(run.returncode, 0, report(run))
                else:
                    self.assertEqual(run.returncode, 0, report(run))
        with self.subTest(check="same summary line"):
            self.assertEqual(summary_lines(runs["node"]), summary_lines(runs["python"]))

    def test_unchanged_copy(self) -> None:
        self.check_runs(failing=[])

    def test_mixed_copy(self) -> None:
        failing = self.flip_three()
        self.assertEqual(len(failing), 3)
        # Mixed in order too: the first and the last file of the folder pass.
        self.assertNotIn(self.names[0], failing)
        self.assertNotIn(self.names[-1], failing)
        self.check_runs(failing)


if __name__ == "__main__":
    unittest.main()
