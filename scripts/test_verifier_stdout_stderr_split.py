#!/usr/bin/env python3
"""Tests that both verifiers put the whole report on standard output and nothing on standard error.

A CI step may keep only a verifier's standard output, or take any byte on
standard error for a warning. docs/how-it-works.md states that the entries,
PASS and FAIL alike, and the summary line go to standard output, and that
standard error is empty whether or not a fixture fails.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are each run with the two streams captured
separately, as bytes. The tests check that:

  - over the repository's fixtures/, the exit code is 0, standard error holds
    zero bytes, and standard output holds one PASS entry per fixture file and
    the summary line;
  - over the same folder with standard output sent to os.devnull, standard
    error still holds zero bytes;
  - over a temporary folder that holds UNCHANGED as it is and a copy of FLIPPED
    with its expected verdict flipped, the exit code is 1, standard output
    holds the PASS entry, the FAIL entry and the summary line, and standard
    error holds zero bytes; the two verifiers' standard output lines are the
    same, and they agree on whether standard error is empty.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_verifier_stdout_stderr_split.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
UNCHANGED = "ait-compact-valid.json"
FLIPPED = "cgt-compact-valid.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
TIMEOUT_SECONDS = 120

# An entry is its verdict line, then what was expected and what was observed.
ENTRY = re.compile(r"^(PASS|FAIL)  (.+)  \[\w+\]\n       expected: .+\n       observed: .+$", re.MULTILINE)
SUMMARY = re.compile(r"^summary: .*$", re.MULTILINE)


def run_verifier(verifier: str, folder: Path, stdout: int = subprocess.PIPE) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [*COMMANDS[verifier], str(folder)],
        cwd=REPO_ROOT,
        # No bytecode, so that Python writes no __pycache__ in the repository.
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"},
        stdin=subprocess.DEVNULL,
        stdout=stdout,
        stderr=subprocess.PIPE,
        timeout=TIMEOUT_SECONDS,
    )


class VerifierStdoutStderrSplitTest(unittest.TestCase):
    def assert_stderr_empty(self, verifier: str, run: subprocess.CompletedProcess[bytes]) -> None:
        self.assertEqual(run.stderr, b"", f"the {verifier} verifier wrote to standard error")

    def assert_report(
        self, run: subprocess.CompletedProcess[bytes], entries: list[tuple[str, str]], summary: str
    ) -> None:
        """Checks that standard output holds `entries`, each once and no other, and the one summary line."""
        text = run.stdout.decode("utf-8")
        self.assertEqual(sorted(ENTRY.findall(text)), sorted(entries))
        self.assertEqual(SUMMARY.findall(text), [summary])

    def test_passing_run_reports_on_stdout_only(self) -> None:
        entries = [("PASS", str(path)) for path in FIXTURES.glob("*.json")]
        self.assertTrue(entries, "fixtures/ holds no fixture")
        count = len(entries)
        for verifier in COMMANDS:
            with self.subTest(verifier=verifier):
                run = run_verifier(verifier, FIXTURES)
                self.assert_stderr_empty(verifier, run)
                self.assertEqual(run.returncode, 0)
                self.assert_report(run, entries, f"summary: {count} pass, 0 fail ({count} fixtures)")

    def test_stderr_stays_empty_with_stdout_discarded(self) -> None:
        for verifier in COMMANDS:
            with self.subTest(verifier=verifier), open(os.devnull, "wb") as devnull:
                run = run_verifier(verifier, FIXTURES, stdout=devnull.fileno())
                self.assert_stderr_empty(verifier, run)
                self.assertEqual(run.returncode, 0)

    def test_failing_run_reports_on_stdout_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aap-stdout-stderr-split-") as tmp:
            folder = Path(tmp)
            shutil.copyfile(FIXTURES / UNCHANGED, folder / UNCHANGED)
            fixture = json.loads((FIXTURES / FLIPPED).read_bytes())
            self.assertEqual(fixture["expected"]["verifyResult"], "ACCEPT", f"REJECT would not flip {FLIPPED}")
            fixture["expected"]["verifyResult"] = "REJECT"
            (folder / FLIPPED).write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
            runs = {verifier: run_verifier(verifier, folder) for verifier in COMMANDS}

        entries = [("PASS", str(folder / UNCHANGED)), ("FAIL", str(folder / FLIPPED))]
        for verifier, run in runs.items():
            with self.subTest(verifier=verifier):
                self.assert_stderr_empty(verifier, run)
                self.assertEqual(run.returncode, 1)
                self.assert_report(run, entries, "summary: 1 pass, 1 fail (2 fixtures)")

        node, python = runs["node"], runs["python"]
        with self.subTest("the two verifiers' standard output lines"):
            self.assertEqual(node.stdout.decode("utf-8").split("\n"), python.stdout.decode("utf-8").split("\n"))
        with self.subTest("the two verifiers agree on whether standard error is empty"):
            self.assertEqual(
                node.stderr == b"", python.stderr == b"", f"node: {node.stderr!r}\npython: {python.stderr!r}"
            )


if __name__ == "__main__":
    unittest.main()
