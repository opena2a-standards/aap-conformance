#!/usr/bin/env python3
"""Tests that both reference verifiers give every fixture the same entry from another working directory, time zone and locale.

A user runs the verifiers on their own machine, from a folder, in a time zone and
under a locale this repository does not choose. The verification time is in the
fixture (verifierState.clockNumericDate), so none of these may change a verdict.
scripts/test_fixture_isolation.py shows that a fixture's entry does not depend on
the other fixtures in the run; this file shows that it does not depend on the
environment of the run.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are run over fixtures/, given as an absolute path:

  - baseline: from the repository's root, in the environment of the tests;
  - then with one thing changed at a time (VARIATIONS): from a new temporary
    folder outside the repository, with TZ far ahead of UTC, with TZ far behind
    UTC, and with LC_ALL=C and LANG=C.

An entry is what a verifier prints for one file: its PASS or FAIL word, the
bracketed fixture type after the path, its expected line and its observed line.
The path is reduced to the file name, so a verifier may print it relative to its
working directory. The tests check that:

  - test_baseline: each verifier exits 0, its summary line reports 0 fail, and it
    prints one whole entry for every *.json file of fixtures/;
  - test_variations_match_baseline: under each variation the exit code, the
    summary line, the number of entries and every fixture's entry are the
    baseline's;
  - test_variations_take_effect: node and the Python interpreter do run in the
    temporary folder and at the UTC offset of each TZ. A machine without the time
    zone database reads an unknown TZ as UTC, and the runs would then show
    nothing.

The tests write nothing in the repository and use no network.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_verifier_environment.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}

BASELINE = "baseline"
OTHER_FOLDER = "working directory outside the repository"
# Each variation and the environment variables it sets. OTHER_FOLDER sets none:
# it is the one that changes the working directory.
VARIATIONS: dict[str, dict[str, str]] = {
    OTHER_FOLDER: {},
    "TZ=Pacific/Kiritimati": {"TZ": "Pacific/Kiritimati"},
    "TZ=Pacific/Pago_Pago": {"TZ": "Pacific/Pago_Pago"},
    "LC_ALL=C and LANG=C": {"LC_ALL": "C", "LANG": "C"},
}
# Minutes ahead of UTC; neither zone has daylight saving time.
UTC_OFFSETS = {"TZ=Pacific/Kiritimati": 14 * 60, "TZ=Pacific/Pago_Pago": -11 * 60}
# Print the working directory and the minutes ahead of UTC, one on each line.
PROBES = {
    "node": ["node", "-e", "console.log(process.cwd()); console.log(-new Date().getTimezoneOffset())"],
    "python": [
        sys.executable,
        "-c",
        "import os, time; print(os.getcwd()); print(time.localtime().tm_gmtoff // 60)",
    ],
}

HEAD_RE = re.compile(r"^(PASS|FAIL)  (.+\.json)  (.*)$")
EXPECTED_PREFIX = "       expected: "
OBSERVED_PREFIX = "       observed: "


class Entry(NamedTuple):
    """What a verifier prints for one file, without the file's path."""

    word: str  # PASS or FAIL
    kind: str  # what follows the path on the first line: the bracketed fixture type
    details: tuple[str, ...]  # the expected line and the observed line


def entries(stdout: str) -> list[tuple[str, Entry]]:
    """The (file name, entry) of each entry in a verifier's output, in the order printed.

    A PASS or FAIL line that names no .json file is kept under the whole line,
    so that it is seen as an entry no fixture accounts for.
    """
    found: list[tuple[str, list[str]]] = []
    open_entry = False
    for line in stdout.splitlines():
        head = HEAD_RE.match(line)
        if head:
            found.append((Path(head[2]).name, [head[1], head[3]]))
            open_entry = True
        elif line.startswith(("PASS", "FAIL")):
            found.append((line, [line[:4], ""]))
            open_entry = True
        elif open_entry and line.startswith((EXPECTED_PREFIX, OBSERVED_PREFIX)):
            found[-1][1].append(line)
        else:
            open_entry = False
    return [(name, Entry(parts[0], parts[1], tuple(parts[2:]))) for name, parts in found]


def summary_lines(run: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in run.stdout.splitlines() if line.startswith("summary:")]


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-3000:]}\nstderr:\n{run.stderr[-2000:]}"


class VerifierEnvironmentTest(unittest.TestCase):
    names: list[str]
    other_folder: Path
    runs: dict[tuple[str, str], subprocess.CompletedProcess[str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.names = sorted(path.name for path in FIXTURES.glob("*.json"))
        tmp = tempfile.TemporaryDirectory(prefix="aap-verifier-environment-")
        cls.addClassCleanup(tmp.cleanup)
        cls.other_folder = Path(tmp.name).resolve()
        cls.runs = {
            (verifier, variation): cls.run_under(variation, [*command, str(FIXTURES)])
            for verifier, command in COMMANDS.items()
            for variation in (BASELINE, *VARIATIONS)
        }

    @classmethod
    def run_under(cls, variation: str, command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            command,
            cwd=cls.other_folder if variation == OTHER_FOLDER else REPO_ROOT,
            # No bytecode, so that Python writes no __pycache__ in the repository.
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **VARIATIONS.get(variation, {})},
            capture_output=True,
            text=True,
            encoding="utf-8",
            # Output in another encoding is then a difference in an entry, not an
            # error that names no fixture.
            errors="backslashreplace",
            timeout=300,
        )

    def setUp(self) -> None:
        self.assertNotEqual(self.names, [], f"{FIXTURES} holds no *.json file, so nothing would be verified")

    def test_baseline(self) -> None:
        total = len(self.names)
        for verifier in COMMANDS:
            run = self.runs[verifier, BASELINE]
            printed = entries(run.stdout)
            with self.subTest(verifier=verifier, check="exit code"):
                self.assertEqual(run.returncode, 0, report(run))
            with self.subTest(verifier=verifier, check="summary line"):
                self.assertEqual(summary_lines(run), [f"summary: {total} pass, 0 fail ({total} fixtures)"], report(run))
            with self.subTest(verifier=verifier, check="files with an entry"):
                self.assertEqual(sorted(name for name, _ in printed), self.names, report(run))
            for name, entry in printed:
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(entry.word, "PASS", entry)
                    self.assertRegex(entry.kind, r"^\[[^\[\]]+\]$")
                    self.assertEqual(len(entry.details), 2, entry)
                    self.assertTrue(entry.details[0].startswith(EXPECTED_PREFIX), entry)
                    self.assertTrue(entry.details[1].startswith(OBSERVED_PREFIX), entry)

    def test_variations_match_baseline(self) -> None:
        for verifier in COMMANDS:
            baseline = self.runs[verifier, BASELINE]
            baseline_entries = dict(entries(baseline.stdout))
            for variation in VARIATIONS:
                run = self.runs[verifier, variation]
                printed = entries(run.stdout)
                with self.subTest(verifier=verifier, variation=variation, check="exit code"):
                    self.assertEqual(run.returncode, baseline.returncode, report(run))
                with self.subTest(verifier=verifier, variation=variation, check="summary line"):
                    self.assertEqual(summary_lines(run), summary_lines(baseline), report(run))
                with self.subTest(verifier=verifier, variation=variation, check="number of entries"):
                    self.assertEqual(len(printed), len(self.names), report(run))
                varied = dict(printed)
                for name in self.names:
                    with self.subTest(verifier=verifier, variation=variation, fixture=name):
                        self.assertIn(name, baseline_entries, "the baseline run printed no entry for this fixture")
                        self.assertIn(name, varied, "this run printed no entry for this fixture")
                        self.assertEqual(varied[name], baseline_entries[name])

    def test_variations_take_effect(self) -> None:
        self.assertFalse(
            self.other_folder.is_relative_to(REPO_ROOT),
            f"{self.other_folder} is inside the repository; set TMPDIR to a folder outside it",
        )
        for runtime, probe in PROBES.items():
            with self.subTest(runtime=runtime, variation=OTHER_FOLDER):
                run = self.run_under(OTHER_FOLDER, probe)
                self.assertEqual(run.returncode, 0, report(run))
                self.assertEqual(Path(run.stdout.splitlines()[0]).resolve(), self.other_folder)
            for variation, offset in UTC_OFFSETS.items():
                with self.subTest(runtime=runtime, variation=variation):
                    run = self.run_under(variation, probe)
                    self.assertEqual(run.returncode, 0, report(run))
                    self.assertEqual(
                        int(run.stdout.splitlines()[1]),
                        offset,
                        f"{runtime} does not know this time zone; is the time zone database installed?",
                    )


if __name__ == "__main__":
    unittest.main()
