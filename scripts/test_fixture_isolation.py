#!/usr/bin/env python3
"""Tests that both reference verifiers give a fixture the same entry alone, copied twice in one folder, and in the full set.

The set holds replay fixtures (fixtures/cgt-compact-replayed.json), so the
verifiers have a notion of a token seen before. A verifier that carried that
state, or any other, from one fixture to the next would give verdicts that depend
on which fixtures sit in the folder and in what order. An implementer who runs a
subset of the fixtures, or keeps a second copy of one, must get the same verdict
for each. scripts/test_summary_line.py holds the summary line and exit code to
the entries printed; it does not show that one fixture's entry is independent of
the other fixtures walked in the same run.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are run over three layouts:

  - the full set: fixtures/ itself, which is only read;
  - alone: for every file in fixtures/, a temporary folder that holds a copy of
    that file and nothing else;
  - twice: one temporary folder that holds every fixture twice, once under its
    own name and once as <name>-copy.json. The copy sorts next to the original,
    so the same token is walked twice in a row.

An entry is what a verifier prints for one file: its PASS or FAIL word, the
bracketed fixture type after the path, its expected line and its observed line.
The path itself is left out, as it differs between layouts. The tests check that:

  - test_full_set_control: each verifier prints one PASS entry for every file of
    fixtures/, with an expected and an observed line, and exits 0. The other
    tests compare against these entries, so they are shown to be whole;
  - test_alone_matches_full_set: a fixture's entry in its own folder is its entry
    in the full set, and that run counts one fixture and exits 0;
  - test_twice_matches_full_set: both copies of every fixture get its entry in
    the full set, the summary counts are twice the full set's and the exit code
    is 0;
  - test_verifiers_agree: the two verifiers print the same entries, the same
    summary line and the same exit code for every one of these runs;
  - test_layouts: the temporary folders hold what is described above, byte for
    byte, and fixtures/ is as it was before the verifiers ran.

Each verifier is started once for the full set, once for the twice folder and
once for each fixture alone: 2 x (N + 2) processes for N fixtures, started once
for the whole class and run several at a time.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_fixture_isolation.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
# Verifier processes run at the same time: one for each fixture alone is too
# slow one after the other.
WORKERS = min(8, os.cpu_count() or 1)

# The layouts that are one folder each; a fixture's own folder is keyed by its file name.
FULL = "the full set"
TWICE = "every fixture twice"

HEAD_RE = re.compile(r"^(PASS|FAIL)  (.+\.json)  (.*)$")
EXPECTED_PREFIX = "       expected: "
OBSERVED_PREFIX = "       observed: "


class Entry(NamedTuple):
    """What a verifier prints for one file, without the file's path."""

    word: str  # PASS or FAIL
    kind: str  # what follows the path on the first line: the bracketed fixture type
    details: tuple[str, ...]  # the expected line and the observed line


def copy_name(name: str) -> str:
    """The file name of the second copy of the fixture file `name`."""
    return f"{name[: -len('.json')]}-copy.json"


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


def run_verifier(verifier: str, folder: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*COMMANDS[verifier], str(folder)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-3000:]}\nstderr:\n{run.stderr[-2000:]}"


def listing(folder: Path) -> str:
    return f"{folder} holds: {', '.join(sorted(path.name for path in folder.iterdir()))}"


class FixtureIsolationTest(unittest.TestCase):
    committed: dict[str, bytes]
    names: list[str]
    folders: dict[str, Path]
    runs: dict[tuple[str, str], subprocess.CompletedProcess[str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.committed = {path.name: path.read_bytes() for path in sorted(FIXTURES.glob("*.json"))}
        cls.names = sorted(cls.committed)

        tmp = tempfile.TemporaryDirectory(prefix="aap-fixture-isolation-")
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)

        cls.folders = {FULL: FIXTURES, TWICE: root / "twice"}
        cls.folders[TWICE].mkdir()
        for name, data in cls.committed.items():
            cls.folders[name] = root / "alone" / name[: -len(".json")]
            cls.folders[name].mkdir(parents=True)
            (cls.folders[name] / name).write_bytes(data)
            (cls.folders[TWICE] / name).write_bytes(data)
            (cls.folders[TWICE] / copy_name(name)).write_bytes(data)

        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            pending = {
                (verifier, layout): pool.submit(run_verifier, verifier, folder)
                for layout, folder in cls.folders.items()
                for verifier in COMMANDS
            }
        cls.runs = {key: future.result() for key, future in pending.items()}

    def setUp(self) -> None:
        self.assertNotEqual(self.names, [], f"{FIXTURES} holds no *.json file, so nothing would be verified")
        self.assertEqual(len(self.runs), len(COMMANDS) * (len(self.names) + 2))

    def full_set_entries(self, verifier: str) -> dict[str, Entry]:
        """Each fixture's entry in `verifier`'s run over the full set, by file name."""
        run = self.runs[verifier, FULL]
        printed = entries(run.stdout)
        self.assertEqual(
            sorted(name for name, _ in printed),
            self.names,
            f"{verifier} did not print one entry for every file of fixtures/\n{report(run)}",
        )
        return dict(printed)

    def test_layouts(self) -> None:
        copies = [copy_name(name) for name in self.names]
        self.assertEqual(set(copies) & set(self.names), set(), "a second copy has the name of a fixture")
        self.assertEqual(len(set(copies)), len(self.names))
        for name in self.names:
            with self.subTest(fixture=name):
                self.assertNotEqual(copy_name(name), name)
                self.assertEqual(
                    {path.name: path.read_bytes() for path in self.folders[name].iterdir()},
                    {name: self.committed[name]},
                )
        self.assertEqual(
            {path.name: path.read_bytes() for path in self.folders[TWICE].iterdir()},
            {
                **self.committed,
                **{copy_name(name): data for name, data in self.committed.items()},
            },
        )
        self.assertEqual(len(list(self.folders[TWICE].iterdir())), 2 * len(self.names))
        # The verifiers have run by now: fixtures/ is as it was read before them.
        self.assertEqual(
            {path.name: path.read_bytes() for path in sorted(FIXTURES.glob("*.json"))},
            self.committed,
            "fixtures/ changed while the tests ran",
        )

    def test_full_set_control(self) -> None:
        total = len(self.names)
        for verifier in COMMANDS:
            run = self.runs[verifier, FULL]
            full = self.full_set_entries(verifier)
            for name in self.names:
                with self.subTest(verifier=verifier, fixture=name):
                    entry = full[name]
                    self.assertEqual(entry.word, "PASS", report(run))
                    self.assertRegex(entry.kind, r"^\[[^\[\]]+\]$")
                    self.assertEqual(len(entry.details), 2, entry)
                    self.assertTrue(entry.details[0].startswith(EXPECTED_PREFIX), entry)
                    self.assertTrue(entry.details[1].startswith(OBSERVED_PREFIX), entry)
            with self.subTest(verifier=verifier, check="summary line and exit code"):
                self.assertEqual(summary_lines(run), [f"summary: {total} pass, 0 fail ({total} fixtures)"], report(run))
                self.assertEqual(run.returncode, 0, report(run))

    def test_alone_matches_full_set(self) -> None:
        for verifier in COMMANDS:
            full = self.full_set_entries(verifier)
            for name in self.names:
                with self.subTest(verifier=verifier, fixture=name):
                    run = self.runs[verifier, name]
                    where = f"{listing(self.folders[name])}\n{report(run)}"
                    self.assertEqual(
                        entries(run.stdout),
                        [(name, full[name])],
                        f"{verifier} gives fixtures/{name} another entry alone than in the full set\n{where}",
                    )
                    self.assertEqual(summary_lines(run), ["summary: 1 pass, 0 fail (1 fixtures)"], where)
                    self.assertEqual(run.returncode, 0, where)

    def test_twice_matches_full_set(self) -> None:
        total = 2 * len(self.names)
        for verifier in COMMANDS:
            full = self.full_set_entries(verifier)
            run = self.runs[verifier, TWICE]
            printed = entries(run.stdout)
            with self.subTest(verifier=verifier, check="files with an entry"):
                self.assertEqual(
                    sorted(name for name, _ in printed),
                    sorted([*self.names, *(copy_name(name) for name in self.names)]),
                    report(run),
                )
            twice = dict(printed)
            for name in self.names:
                for file_name in (name, copy_name(name)):
                    with self.subTest(verifier=verifier, fixture=name, file=file_name):
                        self.assertEqual(
                            twice.get(file_name),
                            full[name],
                            f"{verifier} gives {file_name} another entry than fixtures/{name} has in the full set, "
                            f"in a folder that holds every fixture and its copy as <name>-copy.json\n{report(run)}",
                        )
            with self.subTest(verifier=verifier, check="summary line and exit code"):
                self.assertEqual(summary_lines(run), [f"summary: {total} pass, 0 fail ({total} fixtures)"], report(run))
                self.assertEqual(run.returncode, 0, report(run))

    def test_verifiers_agree(self) -> None:
        for layout, folder in self.folders.items():
            with self.subTest(layout=layout):
                node, python = self.runs["node", layout], self.runs["python", layout]
                both = f"{listing(folder)}\nnode: {report(node)}\npython: {report(python)}"
                self.assertNotEqual(entries(node.stdout), [], both)
                self.assertEqual(sorted(entries(node.stdout)), sorted(entries(python.stdout)), both)
                self.assertEqual(summary_lines(node), summary_lines(python), both)
                self.assertEqual(node.returncode, python.returncode, both)


if __name__ == "__main__":
    unittest.main()
