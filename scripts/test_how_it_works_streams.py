#!/usr/bin/env python3
"""Tests that docs/how-it-works.md states what the verifiers write to each stream, and their exit code.

A person who scripts a verifier keeps standard output as the report and watches
standard error and the exit code. The page states these in two tables: the one
under "Exit codes and piped output", for a passing run, a failing run and a path
that does not exist, and the one under "When a run cannot read its fixtures".
These tests parse both tables, run the Node and the Python verifier with the two
streams captured apart, and check that:

  - the first table has one row for each case of REPORT_CASES, and the second
    has the rows of UNREAD_CASES and no other, each naming the verifiers it
    speaks for, so that each verifier is spoken for once in each case;
  - for each row, each verifier it speaks for gives the exit code and leaves on
    each stream what the row says. A cell in backquotes is the one line the
    stream holds, with `<folder>` standing for the path the verifier was given;
    any other cell is one of the phrases assert_stream checks;
  - the entry of a file that cannot be read has the form the page shows.

The rows of the first table about a reader that has closed are held by
scripts/test_exit_codes_doc.py.

The passing run is over fixtures/, which is only read. Every other case is built
in a temporary folder from copies of fixtures. The file that cannot be opened is
a symbolic link to nothing, which no user can open. The folder that cannot be
listed has its permissions taken away, which does not stop root, so its rows are
skipped for root.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_how_it_works_streams.py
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
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
DOC = REPO_ROOT / "docs" / "how-it-works.md"
FIXTURES = REPO_ROOT / "fixtures"
COMMANDS = {
    "Node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "Python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
TIMEOUT_SECONDS = 120

REPORT_HEADING = "## Exit codes and piped output"
REPORT_COLUMNS = ["Case", "Exit code", "Standard output", "Standard error"]
UNREAD_HEADING = "## When a run cannot read its fixtures"
UNREAD_COLUMNS = ["Case", "Verifier", "Exit code", "Standard output", "Standard error"]

# The cases, as the page words them, and the folder each is run over.
NOT_LISTED = "The folder cannot be listed"
REPORT_CASES = {
    "Every fixture passes": "passing",
    "At least one entry is `FAIL`": "failing",
    "The path does not exist": "missing",
}
UNREAD_CASES = {
    "A fixture file cannot be opened": "not-opened",
    "A fixture file is not JSON": "not-json",
    "The folder holds no `.json` file": "no-json",
    NOT_LISTED: "not-listed",
}

UNCHANGED = "cgt-compact-valid.json"
FLIPPED = "ait-compact-valid.json"
# The file that cannot be read. It sorts before UNCHANGED, so that the entry of
# UNCHANGED shows that the run went on.
UNREAD = "ait-unread.json"

ENTRY = re.compile(r"(PASS|FAIL)  (.+)  \[\w+\]\n       expected: .+\n       observed: .+\n")


class Row(NamedTuple):
    case: str
    verifiers: list[str]
    exit_code: str
    stdout: str
    stderr: str


def section_of(page: str, heading: str) -> str:
    parts = re.split(rf"^{re.escape(heading)}$", page, flags=re.MULTILINE)
    if len(parts) != 2:
        raise AssertionError(f"the page holds {len(parts) - 1} sections headed {heading!r}, not one")
    return re.split(r"^## ", parts[1], maxsplit=1, flags=re.MULTILINE)[0]


def table_rows(section: str, columns: list[str]) -> list[list[str]]:
    """The cells of each row of the one table in `section`, without its header."""
    rows = [
        [cell.strip() for cell in line.strip().strip("|").split("|")]
        for line in section.splitlines()
        if line.startswith("|")
    ]
    if rows[:1] != [columns] or len(rows) < 3 or any(set(cell) - set(":-") for cell in rows[1]):
        raise AssertionError(f"the section does not hold one table with the columns {columns}")
    for row in rows[2:]:
        if len(row) != len(columns):
            raise AssertionError(f"the row {row} does not have {len(columns)} cells")
    return rows[2:]


def load_error_line(section: str) -> re.Pattern[str]:
    """The line the page shows, in the one text block of `section`, for a file that cannot be read."""
    blocks = re.findall(r"^```text\n(.+)\n```$", section, flags=re.MULTILINE)
    if len(blocks) != 1 or "<path>" not in blocks[0] or "<reason>" not in blocks[0]:
        raise AssertionError(f"the section does not show one line with a <path> and a <reason>: {blocks}")
    pattern = re.escape(blocks[0])
    return re.compile(pattern.replace(re.escape("<path>"), "(.+)").replace(re.escape("<reason>"), ".+") + "\n")


def read_report(text: str, load_error: re.Pattern[str]) -> tuple[list[tuple[str, str]], list[str]] | None:
    """The (verdict, path) entries and the unread paths of `text`, or None if it is not a whole report.

    A whole report is the entries, a blank line and the summary line that counts
    them, and nothing else.
    """
    entries: list[tuple[str, str]] = []
    unread: list[str] = []
    at = 0
    while True:
        if entry := ENTRY.match(text, at):
            entries.append((entry[1], entry[2]))
            at = entry.end()
        elif entry := load_error.match(text, at):
            unread.append(entry[1])
            at = entry.end()
        else:
            break
    passed = sum(verdict == "PASS" for verdict, _ in entries)
    total = len(entries) + len(unread)
    if text[at:] != f"\nsummary: {passed} pass, {total - passed} fail ({total} fixtures)\n":
        return None
    return entries, unread


def build_folders(root: Path) -> dict[str, Path]:
    """Builds the folder of each case in `root`; the path of `missing` is left absent."""
    folders = {"passing": FIXTURES}
    for name in ("failing", "missing", "not-opened", "not-json", "no-json", "not-listed"):
        folders[name] = root / name
        if name != "missing":
            folders[name].mkdir()
    for name in ("failing", "not-opened", "not-json", "not-listed"):
        shutil.copyfile(FIXTURES / UNCHANGED, folders[name] / UNCHANGED)

    fixture = json.loads((FIXTURES / FLIPPED).read_bytes())
    if fixture["expected"]["verifyResult"] != "ACCEPT":
        raise AssertionError(f"{FLIPPED} is expected to pin ACCEPT, so that REJECT flips it")
    fixture["expected"]["verifyResult"] = "REJECT"
    (folders["failing"] / FLIPPED).write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")

    (folders["not-opened"] / UNREAD).symlink_to(root / "absent.json")
    half = (FIXTURES / FLIPPED).read_bytes()
    (folders["not-json"] / UNREAD).write_bytes(half[: len(half) // 2])
    shutil.copyfile(FIXTURES / UNCHANGED, folders["no-json"] / "fixture.txt")
    return folders


def run_verifier(verifier: str, folder: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*COMMANDS[verifier], str(folder)],
        cwd=REPO_ROOT,
        # No bytecode, so that Python writes no __pycache__ in the repository.
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        timeout=TIMEOUT_SECONDS,
    )


class HowItWorksStreamsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-how-it-works-streams-")
        cls.addClassCleanup(tmp.cleanup)
        cls.folders = build_folders(Path(tmp.name))
        not_listed = cls.folders["not-listed"]
        not_listed.chmod(0)
        cls.addClassCleanup(not_listed.chmod, 0o700)
        cls.runs = {
            (verifier, folder): run_verifier(verifier, path)
            for verifier in COMMANDS
            for folder, path in cls.folders.items()
        }

    def setUp(self) -> None:
        page = DOC.read_text(encoding="utf-8")
        unread = section_of(page, UNREAD_HEADING)
        self.load_error = load_error_line(unread)
        self.report_rows = [
            Row(case, list(COMMANDS), *cells)
            for case, *cells in table_rows(section_of(page, REPORT_HEADING), REPORT_COLUMNS)
            if case in REPORT_CASES
        ]
        self.unread_rows = [
            Row(case, list(COMMANDS) if verifier == "both" else [verifier], *cells)
            for case, verifier, *cells in table_rows(unread, UNREAD_COLUMNS)
        ]

    def assert_stream(self, stated: str, held: str, folder: str) -> None:
        """Checks that a stream that held `held`, of a run over `folder`, is what the cell `stated` says."""
        if literal := re.fullmatch(r"`([^`]+)`", stated):
            self.assertEqual(held, literal[1].replace("<folder>", str(self.folders[folder])) + "\n")
        elif stated == "empty":
            self.assertEqual(held, "")
        elif stated == "error message":
            self.assertRegex(held, r"\Aerror: .+\n\Z")
        elif stated in ("entries and summary line", "entries, load error and summary line"):
            report = read_report(held, self.load_error)
            self.assertIsNotNone(report, f"not a whole report: {held!r}")
            self.assertEqual(report, self.owed(folder))
            self.assertEqual(bool(report[1]), "load error" in stated, held)
        else:
            self.fail(f"no check for a stream the page says is {stated!r}")

    def owed(self, folder: str) -> tuple[list[tuple[str, str]], list[str]]:
        """The entries and the unread paths a report over `folder` must hold, in file name order."""
        path = self.folders[folder]
        names = sorted(entry.name for entry in path.iterdir() if entry.suffix == ".json")
        failed = {FLIPPED} if folder == "failing" else set()
        return (
            [("FAIL" if name in failed else "PASS", str(path / name)) for name in names if name != UNREAD],
            [str(path / name) for name in names if name == UNREAD],
        )

    def assert_rows_hold(self, rows: list[Row], cases: dict[str, str]) -> None:
        for row in rows:
            for verifier in row.verifiers:
                with self.subTest(case=row.case, verifier=verifier):
                    if row.case == NOT_LISTED and os.geteuid() == 0:
                        self.skipTest("root lists a folder whatever its permissions")
                    folder = cases[row.case]
                    run = self.runs[verifier, folder]
                    self.assertEqual(str(run.returncode), row.exit_code, run)
                    with self.subTest(stream="standard output"):
                        self.assert_stream(row.stdout, run.stdout, folder)
                    with self.subTest(stream="standard error"):
                        self.assert_stream(row.stderr, run.stderr, folder)

    def test_each_case_is_stated_once_for_each_verifier(self) -> None:
        for rows, cases in ((self.report_rows, REPORT_CASES), (self.unread_rows, UNREAD_CASES)):
            stated = sorted((row.case, verifier) for row in rows for verifier in row.verifiers)
            self.assertEqual(stated, sorted((case, verifier) for case in cases for verifier in COMMANDS))

    def test_passing_failing_and_missing_path_rows(self) -> None:
        self.assert_rows_hold(self.report_rows, REPORT_CASES)

    def test_unread_fixtures_rows(self) -> None:
        self.assert_rows_hold(self.unread_rows, UNREAD_CASES)


if __name__ == "__main__":
    unittest.main()
