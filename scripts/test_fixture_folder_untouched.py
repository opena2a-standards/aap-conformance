#!/usr/bin/env python3
"""Tests that both reference verifiers write nothing into the fixture folder and print the same lines when it is read-only.

MANIFEST.sha256 pins the fixture bytes, and users run the verifiers over
vendored or read-only copies of the set: a container volume, a package store, a
submodule. A verifier that left a cache, a temporary file or a rewritten fixture
behind would break the manifest for the next reader, and one that needed to
write there would not run over a read-only copy at all.

fixtures/ is copied into a temporary folder. The Node verifier
(verifiers/node/verify.mjs) and the Python verifier (verifiers/python/verify.py)
are run over the copy, first while it is writable and then, at the same path,
with every file 0o444 and the folder 0o555. The names in the folder and the
SHA-256 of every file are recorded before and after each run. The tests check
that:

  - test_copy_holds_the_committed_fixtures: the copy starts as fixtures/ is, and
    is still that after the last run;
  - test_writable_copy: each verifier exits 0, passes every fixture, and leaves
    the same names and the same bytes;
  - test_read_only_copy: the permissions are the read-only ones, each verifier's
    exit code and standard output are those of its own run over the writable
    copy, and the names and bytes are still the same;
  - test_both_verifiers_print_the_same_lines_over_the_read_only_copy: as
    README.md says of the two verifiers.

Where permissions are not enforced (a run as root) nothing is skipped: the same
assertions hold there. A verifier that writes into the folder or fails over the
read-only copy is a fault in that verifier: these tests are not to be loosened
to fit it.

Every file the tests write is in a temporary folder; fixtures/ is only read. The
copy is made writable again before the temporary folder is removed, whatever the
tests found.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_fixture_folder_untouched.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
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
WRITABLE = "writable copy"
READ_ONLY = "read-only copy"
# The permissions of the folder and of every file in it, for each state of the copy.
MODES = {WRITABLE: (0o755, 0o644), READ_ONLY: (0o555, 0o444)}


class Snapshot(NamedTuple):
    """What a folder holds."""

    names: list[str]  # every file and sub-folder, at any depth, sorted
    digests: dict[str, str]  # the SHA-256 of every file, by name


class Run(NamedTuple):
    """One verifier's run over the copy, and what the copy held on each side of it."""

    exit_code: int
    stdout: str
    stderr: str
    before: Snapshot
    after: Snapshot

    def report(self) -> str:
        return f"exit {self.exit_code}\nstdout:\n{self.stdout[-3000:]}\nstderr:\n{self.stderr[-2000:]}"


def snapshot(folder: Path) -> Snapshot:
    paths = sorted(folder.rglob("*"))
    return Snapshot(
        sorted(path.relative_to(folder).as_posix() for path in paths),
        {
            path.relative_to(folder).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in paths
            if path.is_file()
        },
    )


def set_modes(folder: Path, state: str) -> None:
    """Gives the folder and every file in it the permissions of `state`."""
    folder_mode, file_mode = MODES[state]
    for path in folder.iterdir():
        if path.is_file():
            path.chmod(file_mode)
    folder.chmod(folder_mode)


def modes(folder: Path) -> dict[str, int]:
    """The permissions of the folder (".") and of everything in it, by name."""
    found = {path.name: stat.S_IMODE(path.stat().st_mode) for path in folder.iterdir()}
    return {".": stat.S_IMODE(folder.stat().st_mode), **found}


def run_verifier(verifier: str, folder: Path) -> Run:
    before = snapshot(folder)
    # Bytes, decoded here: text mode would turn a "\r\n" into "\n" and hide it.
    run = subprocess.run(
        [*COMMANDS[verifier], str(folder)],
        cwd=REPO_ROOT,
        # No bytecode, so that Python writes no __pycache__ in the repository.
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        timeout=300,
    )
    return Run(
        run.returncode,
        run.stdout.decode("utf-8", "backslashreplace"),
        run.stderr.decode("utf-8", "backslashreplace"),
        before,
        snapshot(folder),
    )


class FixtureFolderUntouchedTest(unittest.TestCase):
    maxDiff = None

    committed: Snapshot
    original: Snapshot
    final: Snapshot
    modes: dict[str, dict[str, int]]
    runs: dict[tuple[str, str], Run]

    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-fixture-folder-untouched-")
        cls.addClassCleanup(tmp.cleanup)
        copy = Path(tmp.name) / "copy"
        shutil.copytree(FIXTURES, copy)
        # Cleanups run last in, first out: the copy is writable again before
        # tmp.cleanup removes it, also when a run or a test fails.
        cls.addClassCleanup(set_modes, copy, WRITABLE)

        cls.committed = snapshot(FIXTURES)
        cls.original = snapshot(copy)
        cls.modes = {}
        cls.runs = {}
        for state in (WRITABLE, READ_ONLY):
            set_modes(copy, state)
            cls.modes[state] = modes(copy)
            for verifier in COMMANDS:
                cls.runs[verifier, state] = run_verifier(verifier, copy)
        cls.final = snapshot(copy)

    def check_untouched(self, verifier: str, state: str) -> None:
        run = self.runs[verifier, state]
        with self.subTest(verifier=verifier, folder=state, check="names"):
            self.assertEqual(run.after.names, run.before.names, "the run added or removed a file or sub-folder")
        with self.subTest(verifier=verifier, folder=state, check="bytes"):
            changed = [name for name, digest in run.before.digests.items() if run.after.digests.get(name) != digest]
            self.assertEqual(changed, [], "the run changed or removed these files")

    def test_copy_holds_the_committed_fixtures(self) -> None:
        self.assertNotEqual(self.committed.digests, {}, f"{FIXTURES} holds no file, so nothing would be verified")
        self.assertEqual(self.original, self.committed)
        self.assertEqual(self.final, self.original)

    def test_writable_copy(self) -> None:
        total = sum(1 for name in self.original.names if "/" not in name and name.endswith(".json"))
        for verifier in COMMANDS:
            run = self.runs[verifier, WRITABLE]
            with self.subTest(verifier=verifier, check="exit code"):
                self.assertEqual(run.exit_code, 0, run.report())
            with self.subTest(verifier=verifier, check="summary line"):
                last = run.stdout.rstrip("\n").split("\n")[-1]
                self.assertEqual(last, f"summary: {total} pass, 0 fail ({total} fixtures)", run.report())
            self.check_untouched(verifier, WRITABLE)

    def test_read_only_copy(self) -> None:
        folder_mode, file_mode = MODES[READ_ONLY]
        with self.subTest(check="permissions"):
            self.assertEqual(
                self.modes[READ_ONLY], {".": folder_mode, **{name: file_mode for name in self.original.names}}
            )
        for verifier in COMMANDS:
            run, writable = self.runs[verifier, READ_ONLY], self.runs[verifier, WRITABLE]
            with self.subTest(verifier=verifier, check="exit code"):
                self.assertEqual(run.exit_code, writable.exit_code, run.report())
            with self.subTest(verifier=verifier, check="standard output"):
                self.assertEqual(run.stdout.split("\n"), writable.stdout.split("\n"), run.report())
            self.check_untouched(verifier, READ_ONLY)

    def test_both_verifiers_print_the_same_lines_over_the_read_only_copy(self) -> None:
        node, python = self.runs["node", READ_ONLY], self.runs["python", READ_ONLY]
        self.assertEqual(node.stdout.split("\n"), python.stdout.split("\n"))


if __name__ == "__main__":
    unittest.main()
