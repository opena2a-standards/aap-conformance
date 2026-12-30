#!/usr/bin/env python3
"""Tests that both reference verifiers agree on a fixture folder that holds a stray non-fixture entry.

A copy of fixtures/ on an implementer's machine commonly picks up something that
is not a fixture: a .DS_Store, a notes or README file, an extra subfolder. Two
verifiers that list a folder differently would give two answers for that copy.

These tests copy fixtures/ to a temporary folder and add one stray entry to it,
one case at a time (STRAY_ENTRIES): a .DS_Store file of a few arbitrary bytes, a
notes.txt, a README.md and an empty subfolder. The Node verifier (verifiers/node/verify.mjs)
and the Python verifier (verifiers/python/verify.py) are run over the folder, and
for each case the tests check that:

  - the two give the same exit code and the same summary line;
  - each exits 0 and counts every *.json file of the folder as a pass and nothing
    as a fail, so the stray entry is not counted at all. This pins what the
    verifiers do today: a change to it has to change this file too.

The control is the unchanged copy, held to the same checks.

scripts/test_verifier_exit_status.py covers a folder whose only entry is a file
that is not .json. A stray file whose name ends in .json is not covered here:
the verifiers read it as a fixture.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_stray_file_in_fixture_folder.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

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
# Each stray entry by name: the bytes of a file, or None for an empty subfolder.
STRAY_ENTRIES: dict[str, bytes | None] = {
    ".DS_Store": b"\x00\x00\x00\x01Bud1\xff\xfe\x80",  # not UTF-8, so not readable as text either
    "notes.txt": b"copied from aap-conformance\n",
    "README.md": b"# Fixtures\n\nA local copy.\n",
    "extra": None,
}


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-2000:]}\nstderr:\n{run.stderr[-2000:]}"


def summary_lines(run: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in run.stdout.splitlines() if line.startswith("summary:")]


class StrayFileInFixtureFolderTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-stray-entry-")
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "copy"
        # Finder may have left a .DS_Store (git-ignored) in the checkout; the control has none.
        shutil.copytree(FIXTURES, self.folder, ignore=shutil.ignore_patterns(".DS_Store"))

    def check_folder(self) -> None:
        """Runs both verifiers over the folder and checks that they agree and pass every fixture in it."""
        count = len(list(self.folder.glob("*.json")))
        self.assertNotEqual(count, 0, "the copy holds no *.json file")
        runs = {
            verifier: subprocess.run(
                [*command, str(self.folder)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
            )
            for verifier, command in COMMANDS.items()
        }
        node, python = runs["node"], runs["python"]
        both = f"node: {report(node)}\npython: {report(python)}"
        self.assertEqual(node.returncode, python.returncode, f"the exit codes differ\n{both}")
        self.assertEqual(summary_lines(node), summary_lines(python), f"the summary lines differ\n{both}")
        for verifier, run in runs.items():
            with self.subTest(verifier=verifier):
                self.assertEqual(run.returncode, 0, report(run))
                self.assertEqual(
                    summary_lines(run), [f"summary: {count} pass, 0 fail ({count} fixtures)"], report(run)
                )

    def check_with_stray(self, name: str) -> None:
        """Adds the stray entry `name` to the folder, then checks the folder."""
        before = {path.name for path in self.folder.iterdir()}
        self.assertNotIn(name, before, f"fixtures/ already holds {name}")
        data = STRAY_ENTRIES[name]
        if data is None:
            (self.folder / name).mkdir()
        else:
            (self.folder / name).write_bytes(data)
        self.assertEqual({path.name for path in self.folder.iterdir()}, before | {name})
        self.check_folder()

    def test_unchanged_copy(self) -> None:
        # The control: the copy itself passes, so a difference in the other tests comes from the stray entry.
        self.check_folder()

    def test_ds_store(self) -> None:
        self.check_with_stray(".DS_Store")

    def test_notes_txt(self) -> None:
        self.check_with_stray("notes.txt")

    def test_readme_md(self) -> None:
        self.check_with_stray("README.md")

    def test_empty_subfolder(self) -> None:
        self.check_with_stray("extra")


if __name__ == "__main__":
    unittest.main()
