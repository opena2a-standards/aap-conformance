#!/usr/bin/env python3
"""Tests that both reference verifiers refuse a fixture whose verdict is not exactly ACCEPT or REJECT.

A fixture pins its verdict in `expected.verifyResult`, and
schemas/fixture.schema.json allows two strings there, ACCEPT and REJECT. Any
other value pins nothing. A verifier that read `accept` as ACCEPT, or anything
that is not ACCEPT as REJECT, would report PASS for a fixture that states no
verdict. scripts/judging/judging_contract.py holds this for the CGT kind; these
tests hold it for all four token kinds. They copy one valid and one must-reject
fixture of each kind into a temporary folder:

  - test_unrecognised_verdict_is_refused: for each value of UNRECOGNISED, every
    copy carries that value as `expected.verifyResult` and nothing else is
    changed. Each verifier reports every copy as FAIL for having no verdict,
    none as PASS, and exits 1, and the two print the same report;
  - test_unchanged_copies_pass: the control, with nothing changed, written the
    same way. Each verifier reports every copy as PASS and exits 0, so a FAIL in
    the other test does not come from the copying.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_unrecognised_verdict.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}

KINDS = ("ait", "bac", "cgt", "da")
# One valid and one must-reject fixture of each kind: file name -> (kind, verdict).
CHOSEN = {
    f"{kind}-compact-{ending}.json": (kind, verdict)
    for kind in KINDS
    for ending, verdict in (("valid", "ACCEPT"), ("bad-signature", "REJECT"))
}

UNRECOGNISED: tuple[Any, ...] = (
    "accept",
    "reject",
    "Accept",
    "Reject",
    "ACCEPTED",
    "REJCT",
    "",
    " ACCEPT",
    "ACCEPT ",
    " REJECT",
    "REJECT ",
    None,
    True,
    0,
    1,
    ["ACCEPT"],
    ["REJECT"],
)
# The reason both verifiers give for a fixture without a verdict.
NO_VERDICT = "(no verdict: expected.verifyResult is neither ACCEPT nor REJECT)"

ENTRY_RE = re.compile(r"^(PASS|FAIL)  (.+\.json)  (.*)$", re.MULTILINE)


def with_verdict(fixture: dict, verdict: Any) -> dict:
    """A copy of `fixture` in which only `expected.verifyResult` differs."""
    changed = copy.deepcopy(fixture)
    changed["expected"]["verifyResult"] = verdict
    return changed


def entries(stdout: str) -> list[tuple[str, str, str]]:
    """The (file name, PASS or FAIL, rest of the line) of each entry a verifier printed."""
    return [(Path(path).name, status, rest) for status, path, rest in ENTRY_RE.findall(stdout)]


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-3000:]}\nstderr:\n{run.stderr[-2000:]}"


class UnrecognisedVerdictTest(unittest.TestCase):
    def setUp(self) -> None:
        self.committed = {name: (FIXTURES / name).read_bytes() for name in CHOSEN}
        self.fixtures = {name: json.loads(data.decode("utf-8")) for name, data in self.committed.items()}
        for name, (kind, verdict) in CHOSEN.items():
            self.assertEqual(self.fixtures[name]["fixtureType"], kind, f"fixtures/{name}")
            self.assertEqual(self.fixtures[name]["expected"]["verifyResult"], verdict, f"fixtures/{name}")

    def run_over(self, fixtures: dict[str, dict]) -> dict[str, subprocess.CompletedProcess[str]]:
        """Each verifier's run over one temporary folder that holds `fixtures`, by file name."""
        with tempfile.TemporaryDirectory() as tmp:
            for name, fixture in fixtures.items():
                (Path(tmp) / name).write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
            return {
                verifier: subprocess.run(
                    [*command, tmp], cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8", timeout=300
                )
                for verifier, command in COMMANDS.items()
            }

    def test_unrecognised_verdict_is_refused(self) -> None:
        refused = [(name, "FAIL", f"[{kind}]  {NO_VERDICT}") for name, (kind, _) in sorted(CHOSEN.items())]
        for value in UNRECOGNISED:
            runs = self.run_over({name: with_verdict(fixture, value) for name, fixture in self.fixtures.items()})
            for verifier, run in runs.items():
                with self.subTest(verifier=verifier, verifyResult=value):
                    passed = [line for line in run.stdout.splitlines() if line.startswith("PASS")]
                    self.assertEqual(passed, [], f"a fixture without a verdict was reported as PASS\n{report(run)}")
                    self.assertEqual(entries(run.stdout), refused, report(run))
                    # 1 is the verifier's own exit for a failed fixture, not a signal.
                    self.assertEqual(run.returncode, 1, report(run))
                    self.assertEqual(run.stderr, "", report(run))
            with self.subTest(verifyResult=value, check="same report"):
                self.assertEqual(runs["node"].stdout, runs["python"].stdout)

    def test_unchanged_copies_pass(self) -> None:
        passing = [(name, "PASS", f"[{kind}]") for name, (kind, _) in sorted(CHOSEN.items())]
        for verifier, run in self.run_over(self.fixtures).items():
            with self.subTest(verifier=verifier):
                self.assertEqual(entries(run.stdout), passing, report(run))
                self.assertEqual(run.returncode, 0, report(run))
                self.assertEqual(run.stderr, "", report(run))


if __name__ == "__main__":
    unittest.main()
