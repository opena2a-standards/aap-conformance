#!/usr/bin/env python3
"""Tests that on a failing run both verifiers put every entry and the summary line on standard output.

What each verifier wrote on the failing runs below, when this test was written:
the Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) both wrote every entry, a blank line and the
summary line to standard output, and zero bytes to standard error, and both
exited 1. So no assertion here is narrowed: the two are held to the same
standard error, line for line.

The failing run is the one a person wiring the suite into a pipeline reads most
closely. A pipeline that keeps standard output alone must get the whole report
of it: every PASS entry, every FAIL entry and the summary line. Two folders are
built in a temporary folder outside the repository, from copies of files in
fixtures/:

  - `mixed`: MIXED_UNCHANGED as they are, and MIXED_FLIPPED with the expected
    verdict flipped, so that PASS entries and FAIL entries stand in one report;
  - `all-flipped`: ALL_FLIPPED, every one with the expected verdict flipped, so
    that the report holds no PASS entry.

Each list of flipped fixtures holds one that expects ACCEPT and one that
expects REJECT. Only `expected` changes in a flipped copy, and it stays what
schemas/fixture.schema.json asks of that verdict.

Each verifier is run once over each folder, with the two streams captured
separately, as bytes. For each verifier and each folder:

  1. the exit code is not 0, and it is the same for the two verifiers;
  2. standard output holds one entry per file of the folder, in the form the
     README shows (the verdict line, the `expected:` line and the `observed:`
     line), PASS for an unchanged file and FAIL for a flipped one, and after the
     entries the summary line, with nothing else but blank lines;
  3. standard error holds no line of a PASS entry or a FAIL entry and no
     summary line;
  4. the two verifiers' standard output is the same, line for line;
  5. the two verifiers' standard error is the same, line for line.

What the landed tests already hold, and what is added here.
scripts/test_verifier_stdout_stderr_split.py runs a failing folder of two
files, one PASS and one FAIL: exit code 1, zero bytes on standard error, the two
entries and the summary line on standard output in any order, the same standard
output lines from both verifiers. scripts/test_expected_verdict_flipped.py
holds standard error empty over folders in which every fixture is flipped.
Added here: a mixed folder of several PASS and several FAIL entries and an
all-flipped folder held to all five points; the summary line standing after
the entries, with nothing else on standard output; the `expected:` and
`observed:` lines of each entry; standard error searched for report lines by
themselves, so that a verifier that came to write a diagnostic there would
still be held to keeping the report off it; and standard error compared line
for line between the verifiers, not only for being empty.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_failing_run_streams.py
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
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
TIMEOUT_SECONDS = 120

# The mixed folder. In file name order a flipped file stands between unchanged
# ones, so FAIL entries are printed among PASS entries.
MIXED_UNCHANGED = [
    "ait-compact-valid.json",
    "bac-compact-expired.json",
    "cgt-general-valid.json",
    "da-compact-bad-signature.json",
]
MIXED_FLIPPED = ["cgt-compact-expired.json", "cgt-compact-valid.json"]
# The folder in which every file is flipped.
ALL_FLIPPED = [
    "ait-compact-bad-signature.json",
    "bac-compact-valid.json",
    "cgt-hybrid-general-valid.json",
    "da-compact-expired.json",
]
FOLDERS = {"mixed": (MIXED_UNCHANGED, MIXED_FLIPPED), "all-flipped": ([], ALL_FLIPPED)}

ACCEPT = "ACCEPT"
REJECT = "REJECT"
# What a copy flipped to REJECT expects: the fixture format asks a REJECT for a
# reject category and for text the reason contains.
FLIPPED_REJECT = {"verifyResult": REJECT, "rejectCategory": "EXPIRED", "reasonContains": "expired"}
FLIPPED_ACCEPT = {"verifyResult": ACCEPT}

# An entry is its verdict line, then what was expected and what was observed.
VERDICT_LINE = re.compile(r"^(PASS|FAIL)  (.+)  \[(\w+)\]$")
EXPECTED_PREFIX = "       expected: "
OBSERVED_PREFIX = "       observed: "
SUMMARY = re.compile(r"^summary: .*$")
# A line of the report, wherever it stands in a line of standard error: the
# verdict line of an entry, its `expected:` or `observed:` line, the summary.
REPORT_LINE = re.compile(r"^\s*(?:PASS|FAIL)\b|^\s*(?:expected|observed):|^\s*summary:")


def run_verifier(verifier: str, folder: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [*COMMANDS[verifier], str(folder)],
        cwd=REPO_ROOT,
        # No bytecode, so that Python writes no __pycache__ in the repository.
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=TIMEOUT_SECONDS,
    )


def lines_of(stream: bytes) -> list[str]:
    return stream.decode("utf-8", errors="replace").split("\n")


def expected_text(expected: dict) -> str:
    """What an entry's `expected:` line shows for a fixture's `expected`."""
    text = expected["verifyResult"]
    if expected.get("rejectCategory"):
        text += f" [{expected['rejectCategory']}]"
    return text


def build_folder(folder: Path, unchanged: list[str], flipped: list[str]) -> list[dict[str, str]]:
    """Writes the folder and returns the entry a verifier owes each of its files, in file name order.

    An entry has the `status`, the `path` and fixture `type` of its verdict
    line, the text of its `expected:` line, and the `observed` verdict, the one
    the committed fixture pins.
    """
    folder.mkdir()
    owed = []
    for name in sorted([*unchanged, *flipped]):
        committed = json.loads((FIXTURES / name).read_bytes())
        pinned = committed["expected"]["verifyResult"]
        if pinned not in (ACCEPT, REJECT):
            raise AssertionError(f"fixtures/{name} expects {pinned!r}, which these tests cannot flip")
        if name in flipped:
            copy = dict(committed)
            copy["expected"] = dict(FLIPPED_REJECT if pinned == ACCEPT else FLIPPED_ACCEPT)
            (folder / name).write_text(json.dumps(copy, indent=2) + "\n", encoding="utf-8")
            expected = copy["expected"]
        else:
            shutil.copyfile(FIXTURES / name, folder / name)
            expected = committed["expected"]
        owed.append(
            {
                "status": "FAIL" if name in flipped else "PASS",
                "path": str(folder / name),
                "type": committed["fixtureType"],
                "expected": expected_text(expected),
                "observed": pinned,
            }
        )
    return owed


def read_report(lines: list[str]) -> tuple[list[dict[str, str]], list[str], list[str]]:
    """Splits lines into the entries, the non-blank lines printed after the last entry, and the other non-blank lines.

    An entry is three lines in the README's form; `observed` is the verdict
    its `observed:` line starts with.
    """
    entries: list[dict[str, str]] = []
    after: list[str] = []
    other: list[str] = []
    at = 0
    while at < len(lines):
        verdict = VERDICT_LINE.match(lines[at])
        following = lines[at + 1 : at + 3]
        if (
            verdict
            and len(following) == 2
            and following[0].startswith(EXPECTED_PREFIX)
            and following[1].startswith(OBSERVED_PREFIX)
        ):
            observed = following[1].removeprefix(OBSERVED_PREFIX)
            entries.append(
                {
                    "status": verdict[1],
                    "path": verdict[2],
                    "type": verdict[3],
                    "expected": following[0].removeprefix(EXPECTED_PREFIX),
                    "observed": REJECT if observed.startswith(f"{REJECT}[") else observed,
                }
            )
            # A line that stood before this entry is not after the last one.
            other.extend(after)
            after = []
            at += 3
            continue
        if lines[at].strip():
            after.append(lines[at])
        at += 1
    return entries, after, other


def by_path(entries: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(entries, key=lambda entry: entry["path"])


class FailingRunStreamsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-failing-run-streams-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.owed = {
            folder: build_folder(cls.root / folder, unchanged, flipped)
            for folder, (unchanged, flipped) in FOLDERS.items()
        }
        cls.runs = {
            (verifier, folder): run_verifier(verifier, cls.root / folder) for folder in FOLDERS for verifier in COMMANDS
        }

    def describe(self, verifier: str, folder: str) -> str:
        run = self.runs[verifier, folder]
        return (
            f"the {verifier} verifier over the {folder} folder: exit {run.returncode}\n"
            f"stdout: {run.stdout!r}\nstderr: {run.stderr!r}"
        )

    def assert_report_on_stdout_alone(self, verifier: str, folder: str) -> None:
        run = self.runs[verifier, folder]
        owed = self.owed[folder]
        said = self.describe(verifier, folder)
        fails = sum(entry["status"] == "FAIL" for entry in owed)
        summary = f"summary: {len(owed) - fails} pass, {fails} fail ({len(owed)} fixtures)"

        with self.subTest("the exit code is not 0"):
            self.assertNotEqual(run.returncode, 0, said)
        entries, after, other = read_report(lines_of(run.stdout))
        with self.subTest("standard output holds one entry per file, FAIL for each flipped one"):
            self.assertEqual(by_path(entries), by_path(owed), said)
        with self.subTest("standard output holds the summary line after the entries, and nothing else"):
            self.assertEqual(after, [summary], said)
            self.assertEqual(other, [], said)
        with self.subTest("standard error holds no entry and no summary line"):
            self.assertEqual([line for line in lines_of(run.stderr) if REPORT_LINE.search(line)], [], said)

    def assert_verifiers_agree(self, folder: str) -> None:
        node, python = self.runs["node", folder], self.runs["python", folder]
        said = f"{self.describe('node', folder)}\n{self.describe('python', folder)}"
        with self.subTest("the two verifiers' exit codes"):
            self.assertEqual(node.returncode, python.returncode, said)
        with self.subTest("the two verifiers' standard output lines"):
            self.assertEqual(lines_of(node.stdout), lines_of(python.stdout))
        with self.subTest("the two verifiers' standard error lines"):
            self.assertEqual(lines_of(node.stderr), lines_of(python.stderr))

    def test_folders_are_failing_ones_outside_the_repository(self) -> None:
        self.assertNotIn(REPO_ROOT, [self.root.resolve(), *self.root.resolve().parents])
        statuses = {folder: [entry["status"] for entry in owed] for folder, owed in self.owed.items()}
        # Several unchanged fixtures and more than one flipped, of both verdicts.
        self.assertGreaterEqual(statuses["mixed"].count("PASS"), 2)
        self.assertGreaterEqual(statuses["mixed"].count("FAIL"), 2)
        self.assertGreaterEqual(len(statuses["all-flipped"]), 2)
        self.assertEqual(set(statuses["all-flipped"]), {"FAIL"})
        for folder, owed in self.owed.items():
            with self.subTest(folder=folder):
                files = sorted(path.name for path in (self.root / folder).iterdir())
                self.assertEqual(files, [Path(entry["path"]).name for entry in owed])
                flipped_from = {entry["observed"] for entry in owed if entry["status"] == "FAIL"}
                self.assertEqual(flipped_from, {ACCEPT, REJECT}, "the flipped fixtures are not of both verdicts")

    def test_node_mixed_folder(self) -> None:
        self.assert_report_on_stdout_alone("node", "mixed")

    def test_python_mixed_folder(self) -> None:
        self.assert_report_on_stdout_alone("python", "mixed")

    def test_node_all_flipped_folder(self) -> None:
        self.assert_report_on_stdout_alone("node", "all-flipped")

    def test_python_all_flipped_folder(self) -> None:
        self.assert_report_on_stdout_alone("python", "all-flipped")

    def test_verifiers_agree_on_mixed_folder(self) -> None:
        self.assert_verifiers_agree("mixed")

    def test_verifiers_agree_on_all_flipped_folder(self) -> None:
        self.assert_verifiers_agree("all-flipped")


if __name__ == "__main__":
    unittest.main()
