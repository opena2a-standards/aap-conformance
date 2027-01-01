#!/usr/bin/env python3
"""Tests that both reference verifiers end quietly, with their usual exit code, when the reader of their output closes early.

A verifier's exit code is its verdict. A person who runs
`node verifiers/node/verify.mjs fixtures | head -3`, or pipes either verifier
into `grep -q`, closes the pipe before the verifier has finished writing. A
verifier that answers the closed pipe with an unhandled-error stack trace, or
with another exit code than the one it gives a reader that stays, tells that
person something about the pipe in place of the verdict.

The Node verifier (node verifiers/node/verify.mjs FOLDER) and the Python
verifier (the running interpreter on verifiers/python/verify.py FOLDER) are each
run, from the root of the repository, over two folders. The Python verifier is
run a second way as well, with the interpreter's -u option: Python buffers what
it prints to a pipe, 8 KiB or 128 KiB by its version, so whether a closed pipe
is met by a print in the middle of the run or only as the interpreter ends
depends on the interpreter, and unbuffered it is always met by the first print
after the reader closed. The two folders:

  - `fixtures`, the repository's fixture folder, where a run read in full
    exits 0;
  - a temporary folder holding a copy of fixtures/cgt-compact-valid.json whose
    expected verdict is flipped to REJECT, where a run read in full exits
    nonzero.

Over each folder a verifier is run with its standard output a pipe three ways:

  - read in full, which gives the lines and the exit code the other two are
    compared with;
  - with the read end of the pipe closed before the verifier starts, so that
    its first write already finds no reader (the deterministic case);
  - with a reader that reads one line and then closes the pipe. Whether the
    verifier or the reader is first from there is a race, so this case is run
    ONE_LINE_ROUNDS times, and every round has to meet the expectations
    whichever side wins it.

The tests check that:

  - test_read_in_full_prints_the_usual_lines: a run read in full writes nothing
    to standard error. Over `fixtures` it prints, for each fixture file in the
    order of the file names, a PASS line, the expected line and the observed
    line its `expected` member gives, then an empty line and a summary line
    counting every fixture as a pass, and exits 0. Over the folder with the
    flipped fixture it prints the FAIL entry and the summary line counting one
    fail, and does not exit 0. Both verifiers print the same lines, the Python
    verifier with and without -u;
  - test_read_end_closed_before_the_start and
    test_reader_closes_after_one_line: the verifier ends within the timeout;
    its standard error holds no stack trace and no broken-pipe noise (none of
    the strings in NOISE, no stack-frame line of Node, no "Node.js v..." line
    of an uncaught Node error); and its exit code is the exit code of the run
    read in full. The line the reader took before closing is the first line of
    the run read in full.

Every child process has a timeout (CHILD_TIMEOUT_SECONDS): a verifier that does
not end is ended and fails the tests instead of hanging them. Nothing is
skipped on any platform. A verifier that fails these tests has a fault: the
tests are not to be loosened to fit it.

Every file the tests write is in a temporary folder outside the repository;
fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_reader_closes_early.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
SOURCE = FIXTURES / "cgt-compact-valid.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
    # Unbuffered, a print in the middle of the run is what meets the closed pipe.
    "python -u": [sys.executable, "-u", str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
CHILD_TIMEOUT_SECONDS = 60
# The reader that closes after one line races the verifier, so the case is run
# this many times for each verifier and folder.
ONE_LINE_ROUNDS = 5
PASSING = "fixtures/"
FAILING = "folder with the flipped fixture"

# What a broken pipe that is not handled leaves on standard error: Python's
# traceback header and the name of its error, the header Python prints when
# flushing standard output fails as the interpreter ends, the code of Node's
# error and the text of the operating system's.
NOISE = ("Traceback", "BrokenPipeError", "Exception ignored", "EPIPE", "Broken pipe")
# A frame of a Node stack ("    at Socket._write (node:net:1336:8)") and the
# "Node.js v..." line Node prints after an uncaught error.
NODE_STACK_FRAME = re.compile(r"^\s+at \S", re.MULTILINE)
NODE_UNCAUGHT = re.compile(r"^Node\.js v\d", re.MULTILINE)


class Run(NamedTuple):
    """One verifier's run over a folder."""

    exit_code: int | None  # None when the child was ended at the timeout
    stdout: bytes  # what the reader read of the verifier's standard output
    stderr: bytes

    @property
    def lines(self) -> list[str]:
        return self.stdout.decode("utf-8", "backslashreplace").split("\n")

    @property
    def errors(self) -> str:
        return self.stderr.decode("utf-8", "backslashreplace")

    def report(self) -> str:
        ended = "ended at the timeout" if self.exit_code is None else f"exit {self.exit_code}"
        return (
            f"{ended}, {len(self.stdout)} bytes of standard output read, ending:\n"
            f"{self.stdout[-600:].decode('utf-8', 'backslashreplace')}\n"
            f"stderr:\n{self.errors[-3000:]}"
        )


def environment() -> dict[str, str]:
    # No bytecode, so that Python writes no __pycache__ in the repository.
    return {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


class Verifier:
    """A verifier started over a folder, ended at the timeout if it has not ended by itself.

    Its standard error goes to a temporary file, so that it can be read after
    the verifier has ended however much was written to it.
    """

    def __init__(self, verifier: str, folder: str, stdout: int) -> None:
        self.stderr = tempfile.TemporaryFile()
        try:
            self.child = subprocess.Popen(
                [*COMMANDS[verifier], folder],
                cwd=REPO_ROOT,
                env=environment(),
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=self.stderr,
            )
        except BaseException:
            self.stderr.close()
            raise
        self.timed_out = False
        self.timer = threading.Timer(CHILD_TIMEOUT_SECONDS, self._end)
        self.timer.daemon = True
        self.timer.start()

    def _end(self) -> None:
        self.timed_out = True
        self.child.kill()

    def finish(self, stdout: bytes) -> Run:
        """Waits for the verifier to end, by itself or at the timeout, and gives its run."""
        try:
            exit_code = self.child.wait()
        except BaseException:
            self.child.kill()
            self.child.wait()
            raise
        finally:
            self.timer.cancel()
        with self.stderr:
            self.stderr.seek(0)
            stderr = self.stderr.read()
        return Run(None if self.timed_out else exit_code, stdout, stderr)


def run_read_in_full(verifier: str, folder: str) -> Run:
    """Runs the verifier with standard output a pipe that is read to its end."""
    started = Verifier(verifier, folder, subprocess.PIPE)
    with started.child.stdout as pipe:
        stdout = pipe.read()
    return started.finish(stdout)


def run_read_end_closed(verifier: str, folder: str) -> Run:
    """Runs the verifier with standard output a pipe whose read end was closed before the start."""
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        started = Verifier(verifier, folder, write_end)
    finally:
        os.close(write_end)
    return started.finish(b"")


def run_reader_takes_one_line(verifier: str, folder: str) -> Run:
    """Runs the verifier with standard output a pipe whose reader reads one line and closes."""
    started = Verifier(verifier, folder, subprocess.PIPE)
    with started.child.stdout as pipe:
        line = pipe.readline()
    return started.finish(line)


class ReaderClosesEarlyTest(unittest.TestCase):
    maxDiff = 4000

    folders: dict[str, str]
    flipped: Path
    full: dict[tuple[str, str], Run]
    closed: dict[tuple[str, str], Run]
    one_line: dict[tuple[str, str], list[Run]]

    @classmethod
    def setUpClass(cls) -> None:
        # In the system's temporary folder, which is outside the repository.
        tmp = tempfile.TemporaryDirectory(prefix="aap-reader-closes-early-")
        cls.addClassCleanup(tmp.cleanup)
        folder = Path(tmp.name).resolve() / "fixtures"
        folder.mkdir()
        if REPO_ROOT in folder.parents:
            raise AssertionError(f"the temporary folder {folder} is inside the repository {REPO_ROOT}")
        flipped = json.loads(SOURCE.read_bytes())
        if flipped["expected"]["verifyResult"] != "ACCEPT":
            raise AssertionError(f"{SOURCE} is expected to pin ACCEPT, so that REJECT flips it")
        flipped["expected"]["verifyResult"] = "REJECT"
        cls.flipped = folder / SOURCE.name
        cls.flipped.write_text(json.dumps(flipped, indent=2) + "\n", encoding="utf-8")

        # `fixtures` is given the way README.md gives it, relative to the root
        # of the repository, where every verifier is run.
        cls.folders = {PASSING: "fixtures", FAILING: str(folder)}
        cls.full, cls.closed, cls.one_line = {}, {}, {}
        for state, path in cls.folders.items():
            for verifier in COMMANDS:
                cls.full[verifier, state] = run_read_in_full(verifier, path)
                cls.closed[verifier, state] = run_read_end_closed(verifier, path)
                cls.one_line[verifier, state] = [
                    run_reader_takes_one_line(verifier, path) for _ in range(ONE_LINE_ROUNDS)
                ]

    def expected_lines_over_fixtures(self) -> list[str]:
        """The lines a verifier prints over `fixtures`, but for the reason of a rejection.

        An observed line of a fixture that pins REJECT is given up to the
        reason, which is the verifier's own wording.
        """
        lines = []
        names = sorted(path.name for path in FIXTURES.glob("*.json"))
        self.assertTrue(names, f"no fixture files in {FIXTURES}")
        for name in names:
            fixture = json.loads((FIXTURES / name).read_bytes())
            expected = fixture["expected"]
            category = expected.get("rejectCategory")
            lines.append(f"PASS  fixtures/{name}  [{fixture['fixtureType']}]")
            lines.append(f"       expected: {expected['verifyResult']}" + (f" [{category}]" if category else ""))
            if expected["verifyResult"] == "ACCEPT":
                lines.append("       observed: ACCEPT")
            else:
                lines.append(f"       observed: REJECT[{category}: " if category else "       observed: REJECT[")
        return [*lines, "", f"summary: {len(names)} pass, 0 fail ({len(names)} fixtures)", ""]

    def test_read_in_full_prints_the_usual_lines(self) -> None:
        for (verifier, state), run in self.full.items():
            where = {"verifier": verifier, "folder": state}
            with self.subTest(**where, check="ended within the timeout"):
                self.assertIsNotNone(run.exit_code, run.report())
            with self.subTest(**where, check="nothing on standard error"):
                self.assertEqual(run.errors, "", run.report())

        expected = self.expected_lines_over_fixtures()
        for verifier in COMMANDS:
            run = self.full[verifier, PASSING]
            with self.subTest(verifier=verifier, folder=PASSING, check="exit code"):
                self.assertEqual(run.exit_code, 0, run.report())
            with self.subTest(verifier=verifier, folder=PASSING, check="lines"):
                # A rejection's observed line is compared up to its reason.
                printed = [
                    line[: len(want)] if want.startswith("       observed: REJECT[") else line
                    for line, want in zip(run.lines, expected)
                ]
                self.assertEqual(printed, expected, run.report())
                self.assertEqual(len(run.lines), len(expected), run.report())
                for line, want in zip(run.lines, expected):
                    if want.startswith("       observed: REJECT["):
                        self.assertRegex(line, r"^       observed: REJECT\[[A-Z_]+: .+\]$", run.report())

            run = self.full[verifier, FAILING]
            with self.subTest(verifier=verifier, folder=FAILING, check="exit code"):
                self.assertIsNotNone(run.exit_code, run.report())
                self.assertNotEqual(run.exit_code, 0, run.report())
            with self.subTest(verifier=verifier, folder=FAILING, check="lines"):
                self.assertEqual(
                    run.lines,
                    [
                        f"FAIL  {self.flipped}  [cgt]",
                        "       expected: REJECT",
                        "       observed: ACCEPT",
                        "",
                        "summary: 0 pass, 1 fail (1 fixtures)",
                        "",
                    ],
                    run.report(),
                )

        for state in self.folders:
            node = self.full["node", state]
            for verifier in COMMANDS:
                with self.subTest(folder=state, check=f"node and {verifier} print the same lines"):
                    other = self.full[verifier, state]
                    self.assertEqual(
                        node.lines, other.lines, f"node: {node.report()}\n{verifier}: {other.report()}"
                    )

    def check_ends_quietly_with_the_verdict(self, run: Run, full: Run, **where: object) -> None:
        """Checks the three expectations of a run whose reader closed early against the run read in full."""
        with self.subTest(**where, check="ended within the timeout"):
            self.assertIsNotNone(run.exit_code, run.report())
        with self.subTest(**where, check="no stack trace and no broken-pipe noise on standard error"):
            for noise in NOISE:
                self.assertNotIn(noise.lower(), run.errors.lower(), run.report())
            self.assertNotRegex(run.errors, NODE_STACK_FRAME, run.report())
            self.assertNotRegex(run.errors, NODE_UNCAUGHT, run.report())
        with self.subTest(**where, check="exit code of the run read in full"):
            self.assertIsNotNone(full.exit_code, f"read in full: {full.report()}")
            self.assertEqual(
                run.exit_code,
                full.exit_code,
                f"reader closed early: {run.report()}\nread in full: {full.report()}",
            )

    def test_read_end_closed_before_the_start(self) -> None:
        for (verifier, state), run in self.closed.items():
            self.check_ends_quietly_with_the_verdict(
                run, self.full[verifier, state], verifier=verifier, folder=state
            )

    def test_reader_closes_after_one_line(self) -> None:
        for (verifier, state), runs in self.one_line.items():
            full = self.full[verifier, state]
            self.assertEqual(len(runs), ONE_LINE_ROUNDS)
            for number, run in enumerate(runs, start=1):
                where = {"verifier": verifier, "folder": state, "round": number}
                self.check_ends_quietly_with_the_verdict(run, full, **where)
                with self.subTest(**where, check="the reader took the first line"):
                    self.assertEqual(run.stdout, full.stdout.split(b"\n")[0] + b"\n", run.report())

    def test_exit_codes_read_in_full_tell_the_folders_apart(self) -> None:
        # Without this a verifier that always exits 0, or never does, would
        # keep "its" exit code in every case above.
        for verifier in COMMANDS:
            with self.subTest(verifier=verifier):
                passing, failing = self.full[verifier, PASSING], self.full[verifier, FAILING]
                self.assertEqual(passing.exit_code, 0, passing.report())
                self.assertIsNotNone(failing.exit_code, failing.report())
                self.assertNotEqual(failing.exit_code, 0, failing.report())


if __name__ == "__main__":
    unittest.main()
