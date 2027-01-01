#!/usr/bin/env python3
"""Tests that both reference verifiers deliver their whole output to a pipe whose reader is slow to start.

README.md promises an entry per fixture and then a summary line, the same from
both verifiers. A CI log, grep or tee reads a verifier's standard output through
a pipe, and may fall behind. A pipe holds about 64 KiB: a verifier that ends its
process while more than that is still queued loses the rest, so the reader gets
the first entries, no summary line and, over a failing folder, no FAIL entry,
while the exit code is as usual. Into a file the same output is whole.

In a temporary folder the tests write COPIES copies of
fixtures/cgt-compact-valid.json under distinct names, enough that each verifier
prints at least MIN_OUTPUT_BYTES (200 KiB). The Node verifier
(node verifiers/node/verify.mjs FOLDER) and the Python verifier (the running
interpreter on verifiers/python/verify.py FOLDER) are each run over the folder
two ways: with standard output a pipe that nothing reads for READER_DELAY_SECONDS
(about a second), and with standard output an ordinary file. Then one more copy
is added, whose expected verdict is flipped to REJECT and whose name sorts last,
and the four runs are made again. The tests check that:

  - test_passing_folder: for each verifier the output is at least 200 KiB, the
    pipe's bytes are the file's bytes, there is a PASS entry per file and no
    FAIL entry, the last non-empty line is the summary line counting every file
    as a pass, and the exit code is 0;
  - test_failing_folder: for each verifier the pipe's bytes are the file's
    bytes, there is an entry per file, exactly one of them a FAIL entry and that
    one for the flipped copy, the last non-empty line is the summary line
    counting one fail, and the exit code is not 0;
  - test_both_verifiers_print_the_same_lines: over each folder, through the pipe
    and into the file.

Every child process has a timeout (CHILD_TIMEOUT_SECONDS): a verifier blocked on
the pipe is ended and fails the tests instead of hanging them. Nothing is
skipped on any platform. A verifier whose output through the slow pipe is short
has a fault: these tests are not to be loosened to fit it.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_large_output_pipe.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE = REPO_ROOT / "fixtures" / "cgt-compact-valid.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
# An entry is three lines and at least 70 bytes, so 3000 of them pass 200 KiB
# whatever the temporary folder is called.
COPIES = 3000
MIN_OUTPUT_BYTES = 200 * 1024
# Sorts after every other copy: its entry is the last one before the summary line.
FLIPPED_NAME = "cgt-compact-valid-9999-verdict-flipped.json"
READER_DELAY_SECONDS = 1.0
CHILD_TIMEOUT_SECONDS = 60
PIPE = "slow pipe"
FILE = "file"
PASSING = "passing folder"
FAILING = "failing folder"


class Run(NamedTuple):
    """One verifier's run over the folder."""

    exit_code: int | None  # None when the child was ended at the timeout
    stdout: bytes
    stderr: bytes

    @property
    def lines(self) -> list[str]:
        return self.stdout.decode("utf-8", "backslashreplace").split("\n")

    def report(self) -> str:
        ended = "ended at the timeout" if self.exit_code is None else f"exit {self.exit_code}"
        return (
            f"{ended}, {len(self.stdout)} bytes of standard output, ending:\n"
            f"{self.stdout[-600:].decode('utf-8', 'backslashreplace')}\n"
            f"stderr:\n{self.stderr[-2000:].decode('utf-8', 'backslashreplace')}"
        )


def environment() -> dict[str, str]:
    # No bytecode, so that Python writes no __pycache__ in the repository.
    return {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


def run_into_slow_pipe(verifier: str, folder: Path) -> Run:
    """Runs the verifier with standard output a pipe that is not read for READER_DELAY_SECONDS."""
    child = subprocess.Popen(
        [*COMMANDS[verifier], str(folder)],
        cwd=REPO_ROOT,
        env=environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        time.sleep(READER_DELAY_SECONDS)
        stdout, stderr = child.communicate(timeout=CHILD_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        child.kill()
        stdout, stderr = child.communicate()
        return Run(None, stdout, stderr)
    except BaseException:
        child.kill()
        child.communicate()
        raise
    return Run(child.returncode, stdout, stderr)


def run_into_file(verifier: str, folder: Path, output: Path) -> Run:
    """Runs the verifier with standard output the ordinary file `output`."""
    with output.open("wb") as stdout:
        try:
            run = subprocess.run(
                [*COMMANDS[verifier], str(folder)],
                cwd=REPO_ROOT,
                env=environment(),
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=subprocess.PIPE,
                timeout=CHILD_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as expired:
            return Run(None, output.read_bytes(), expired.stderr or b"")
    return Run(run.returncode, output.read_bytes(), run.stderr)


class LargeOutputPipeTest(unittest.TestCase):
    maxDiff = 4000

    folder: Path
    copies: list[str]
    runs: dict[tuple[str, str, str], Run]

    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-large-output-pipe-")
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name) / "fixtures"
        cls.folder.mkdir()
        outputs = Path(tmp.name) / "outputs"
        outputs.mkdir()

        source = SOURCE.read_bytes()
        cls.copies = [f"cgt-compact-valid-{number:04d}.json" for number in range(1, COPIES + 1)]
        for name in cls.copies:
            (cls.folder / name).write_bytes(source)

        cls.runs = {}
        for state in (PASSING, FAILING):
            if state == FAILING:
                flipped = json.loads(source)
                flipped["expected"]["verifyResult"] = "REJECT"
                (cls.folder / FLIPPED_NAME).write_text(json.dumps(flipped, indent=2) + "\n", encoding="utf-8")
            for verifier in COMMANDS:
                cls.runs[verifier, state, PIPE] = run_into_slow_pipe(verifier, cls.folder)
                cls.runs[verifier, state, FILE] = run_into_file(
                    verifier, cls.folder, outputs / f"{verifier}-{state.split()[0]}.txt"
                )

    def check_pipe_bytes_are_file_bytes(self, verifier: str, state: str) -> None:
        pipe, file = self.runs[verifier, state, PIPE], self.runs[verifier, state, FILE]
        # Not assertEqual on the bytes: its message would print both, 200 KiB each.
        self.assertTrue(
            pipe.stdout == file.stdout,
            f"{len(pipe.stdout)} bytes arrived through the slow pipe, the file holds {len(file.stdout)}.\n"
            f"slow pipe: {pipe.report()}\nfile: {file.report()}",
        )

    def check_entries_and_summary(self, verifier: str, state: str, passes: int, fails: int) -> None:
        """Checks one verifier's runs over the folder, through the pipe and into the file."""
        for way in (PIPE, FILE):
            run = self.runs[verifier, state, way]
            where = {"verifier": verifier, "folder": state, "stdout": way}
            with self.subTest(**where, check="not ended at the timeout"):
                self.assertIsNotNone(run.exit_code, run.report())
            lines = run.lines
            with self.subTest(**where, check="PASS entries"):
                self.assertEqual(sum(1 for line in lines if line.startswith("PASS  ")), passes, run.report())
            with self.subTest(**where, check="FAIL entries"):
                self.assertEqual(sum(1 for line in lines if line.startswith("FAIL  ")), fails, run.report())
            with self.subTest(**where, check="summary line is the last non-empty line"):
                last = [line for line in lines if line.strip()][-1:]
                self.assertEqual(
                    last, [f"summary: {passes} pass, {fails} fail ({passes + fails} fixtures)"], run.report()
                )

    def test_passing_folder(self) -> None:
        for verifier in COMMANDS:
            self.check_entries_and_summary(verifier, PASSING, passes=COPIES, fails=0)
            for way in (PIPE, FILE):
                with self.subTest(verifier=verifier, stdout=way, check="exit code"):
                    run = self.runs[verifier, PASSING, way]
                    self.assertEqual(run.exit_code, 0, run.report())
            with self.subTest(verifier=verifier, check="at least 200 KiB printed"):
                file = self.runs[verifier, PASSING, FILE]
                self.assertGreaterEqual(len(file.stdout), MIN_OUTPUT_BYTES, file.report())
            with self.subTest(verifier=verifier, check="pipe bytes are file bytes"):
                self.check_pipe_bytes_are_file_bytes(verifier, PASSING)

    def test_failing_folder(self) -> None:
        for verifier in COMMANDS:
            self.check_entries_and_summary(verifier, FAILING, passes=COPIES, fails=1)
            for way in (PIPE, FILE):
                run = self.runs[verifier, FAILING, way]
                with self.subTest(verifier=verifier, stdout=way, check="exit code"):
                    self.assertIsNotNone(run.exit_code, run.report())
                    self.assertNotEqual(run.exit_code, 0, run.report())
                with self.subTest(verifier=verifier, stdout=way, check="the FAIL entry is the flipped copy's"):
                    self.assertEqual(
                        [line for line in run.lines if line.startswith("FAIL  ")],
                        [f"FAIL  {self.folder / FLIPPED_NAME}  [cgt]"],
                        run.report(),
                    )
            with self.subTest(verifier=verifier, check="at least 200 KiB printed"):
                file = self.runs[verifier, FAILING, FILE]
                self.assertGreaterEqual(len(file.stdout), MIN_OUTPUT_BYTES, file.report())
            with self.subTest(verifier=verifier, check="pipe bytes are file bytes"):
                self.check_pipe_bytes_are_file_bytes(verifier, FAILING)

    def test_both_verifiers_print_the_same_lines(self) -> None:
        for state in (PASSING, FAILING):
            for way in (PIPE, FILE):
                with self.subTest(folder=state, stdout=way):
                    node, python = self.runs["node", state, way], self.runs["python", state, way]
                    self.assertTrue(
                        node.lines == python.lines,
                        f"node printed {len(node.lines)} lines, python {len(python.lines)}.\n"
                        f"node: {node.report()}\npython: {python.report()}",
                    )


if __name__ == "__main__":
    unittest.main()
