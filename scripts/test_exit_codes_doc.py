#!/usr/bin/env python3
"""Tests that both verifiers give the exit codes and use the streams docs/how-it-works.md states.

The section "Exit codes and piped output" of the page holds a table with one
row per case: the case, the exit code, and what standard output and standard
error hold. A person who puts a verifier into a CI step or a shell pipe relies
on it. These tests read the table from the page and check that:

  - its rows are the cases of CASES, each once: a row no case here runs, or a
    case the page has no row for, fails;
  - for each row, the Node and the Python verifier give the exit code the row
    states and leave on each stream what the row says, in the words of
    STREAMS: over the fixtures folder; over a temporary copy of it in which
    one fixture's expected verdict is flipped; over a path that does not
    exist; and over the first two again with standard output a pipe whose
    read end was closed before the verifier started, so that no timing
    decides whether the verifier meets a closed pipe;
  - behind a bash pipe, the shell reports the verifier's exit code with
    `set -o pipefail`, and the last command's without it.

That a slow reader gets all the output is held by test_large_output_pipe.py,
and a reader that closes in the middle of a run by test_reader_closes_early.py.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_exit_codes_doc.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
DOC = REPO_ROOT / "docs" / "how-it-works.md"
FIXTURES = REPO_ROOT / "fixtures"
FLIPPED = "cgt-compact-valid.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
TIMEOUT_SECONDS = 120

HEADING = "## Exit codes and piped output"
COLUMNS = ["Case", "Exit code", "Standard output", "Standard error"]
# The cases the tests run, as the page words them: the folder the verifier is
# given, and whether the reader of its standard output has closed.
CASES = {
    "Every fixture passes": ("passing", False),
    "At least one entry is `FAIL`": ("failing", False),
    "The path does not exist": ("missing", False),
    "Every fixture passes, output piped to a reader that has closed": ("passing", True),
    "At least one entry is `FAIL`, output piped to a reader that has closed": ("failing", True),
}

ENTRY = re.compile(r"^(PASS|FAIL)  (.+)  \[\w+\]$", re.MULTILINE)
SUMMARY = re.compile(r"^summary: (\d+) pass, (\d+) fail \((\d+) fixtures\)$", re.MULTILINE)
# A Python traceback, a frame of a Node stack, or the line Node ends one with.
UNCAUGHT = re.compile(r"^Traceback |^Exception ignored|^\s+at \S|^Node\.js v\d", re.MULTILINE)


class Run(NamedTuple):
    exit_code: int
    stdout: str | None  # None when the reader had closed, so nothing was read
    stderr: str


def holds_entries(text: str | None) -> bool:
    """Whether `text` is a whole report: an entry per fixture, then the summary line that counts them."""
    if text is None:
        return False
    verdicts = [verdict for verdict, _ in ENTRY.findall(text)]
    counts = (verdicts.count("PASS"), verdicts.count("FAIL"), len(verdicts))
    summaries = [tuple(map(int, found)) for found in SUMMARY.findall(text)]
    return len(verdicts) == len(list(FIXTURES.glob("*.json"))) and summaries == [counts]


def holds_error_message(text: str | None) -> bool:
    return bool(text) and text.startswith("error: ") and not UNCAUGHT.search(text) and not ENTRY.search(text)


# What the page says a stream holds, and the check of it.
STREAMS = {
    "entries and summary line": holds_entries,
    "error message": holds_error_message,
    "empty": lambda text: text == "",
    "not read": lambda text: text is None,
}


def table_rows(page: str) -> list[list[str]]:
    """The cells of each row of the one table in the section of `page`, without its header."""
    parts = re.split(rf"^{re.escape(HEADING)}$", page, flags=re.MULTILINE)
    if len(parts) != 2:
        raise AssertionError(f"the page holds {len(parts) - 1} sections headed {HEADING!r}, not one")
    section = re.split(r"^## ", parts[1], maxsplit=1, flags=re.MULTILINE)[0]
    rows = [
        [cell.strip() for cell in line.strip().strip("|").split("|")]
        for line in section.splitlines()
        if line.startswith("|")
    ]
    if rows[:1] != [COLUMNS] or len(rows) < 2 or any(set(cell) - set(":-") for cell in rows[1]):
        raise AssertionError(f"the section does not hold one table with the columns {COLUMNS}")
    for row in rows[2:]:
        if len(row) != len(COLUMNS):
            raise AssertionError(f"the row {row} does not have {len(COLUMNS)} cells")
    return rows[2:]


def run_verifier(verifier: str, folder: str, reader_closed: bool) -> Run:
    environment = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"}
    write_end = None
    if reader_closed:
        read_end, write_end = os.pipe()
        os.close(read_end)
    try:
        proc = subprocess.run(
            [*COMMANDS[verifier], folder],
            cwd=REPO_ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if write_end is None else write_end,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            timeout=TIMEOUT_SECONDS,
        )
    finally:
        if write_end is not None:
            os.close(write_end)
    return Run(proc.returncode, proc.stdout, proc.stderr)


class ExitCodesDocTest(unittest.TestCase):
    folders: dict[str, str]
    runs: dict[tuple[str, str], Run]

    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-exit-codes-doc-")
        cls.addClassCleanup(tmp.cleanup)
        failing = Path(tmp.name) / "fixtures"
        shutil.copytree(FIXTURES, failing)
        fixture = json.loads((failing / FLIPPED).read_bytes())
        if fixture["expected"]["verifyResult"] != "ACCEPT":
            raise AssertionError(f"{FLIPPED} is expected to pin ACCEPT, so that REJECT flips it")
        fixture["expected"]["verifyResult"] = "REJECT"
        (failing / FLIPPED).write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")

        cls.folders = {"passing": "fixtures", "failing": str(failing), "missing": str(Path(tmp.name) / "absent")}
        with ThreadPoolExecutor(max_workers=4) as pool:
            started = {
                (verifier, case): pool.submit(run_verifier, verifier, cls.folders[folder], closed)
                for verifier in COMMANDS
                for case, (folder, closed) in CASES.items()
            }
            cls.runs = {key: future.result() for key, future in started.items()}

    def setUp(self) -> None:
        self.page = DOC.read_text(encoding="utf-8")
        self.rows = table_rows(self.page)

    def test_rows_are_the_cases_run_here(self) -> None:
        self.assertEqual(sorted(row[0] for row in self.rows), sorted(CASES))

    def test_both_verifiers_do_what_each_row_states(self) -> None:
        for case, exit_code, stdout, stderr in self.rows:
            for verifier in COMMANDS:
                with self.subTest(case=case, verifier=verifier):
                    self.assertIn(case, CASES, "no case of this test runs the row")
                    run = self.runs[verifier, case]
                    self.assertEqual(str(run.exit_code), exit_code, run)
                    for name, stated, held in (
                        ("standard output", stdout, run.stdout),
                        ("standard error", stderr, run.stderr),
                    ):
                        self.assertIn(stated, STREAMS, f"no check for what the page says of {name}")
                        self.assertTrue(STREAMS[stated](held), f"{name} is not {stated!r}: {held!r}")

    def test_folders_give_the_cases_their_names(self) -> None:
        # Without this a flip that changed nothing would leave the cases alike.
        for verifier in COMMANDS:
            for case, failed in (
                ("Every fixture passes", []),
                ("At least one entry is `FAIL`", [str(Path(self.folders["failing"]) / FLIPPED)]),
            ):
                with self.subTest(verifier=verifier, case=case):
                    entries = ENTRY.findall(self.runs[verifier, case].stdout)
                    self.assertEqual([path for verdict, path in entries if verdict == "FAIL"], failed)

    def test_pipefail_gives_the_exit_code_of_the_verifier(self) -> None:
        self.assertIn("\nset -o pipefail\n", self.page)
        stated = {row[0]: int(row[1]) for row in self.rows}["At least one entry is `FAIL`"]
        for verifier, command in COMMANDS.items():
            pipe = f"{shlex.join([*command, self.folders['failing']])} | head -3"
            for script, expected in ((pipe, 0), (f"set -o pipefail\n{pipe}", stated)):
                with self.subTest(verifier=verifier, script=script):
                    proc = subprocess.run(
                        ["bash", "-c", script],
                        cwd=REPO_ROOT,
                        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        encoding="utf-8",
                        timeout=TIMEOUT_SECONDS,
                    )
                    self.assertEqual(proc.returncode, expected, proc)
                    self.assertEqual(len(proc.stdout.splitlines()), 3, proc)


if __name__ == "__main__":
    unittest.main()
