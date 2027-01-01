#!/usr/bin/env python3
"""Tests that both verifiers print the same lines and exit code to a file, a pipe and a terminal.

A person runs a verifier in a terminal, redirects it to a file, or pipes it to
another program. Node writes to those three kinds of standard output in
different ways, and a program may choose to print differently to a terminal,
with colour sequences for instance. README.md and docs/how-it-works.md promise
one report, whichever it is.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are each run with standard output a regular file,
a pipe, and a pseudo-terminal opened with the standard library's pty module,
whose carriage-return line-feed pairs are turned back into line feeds. They are
run so over two folders: the repository's fixtures/, and a temporary folder that
holds only a copy of FLIPPED with its expected verdict flipped. The tests check
that:

  - each verifier's three outputs are the same lines;
  - its exit code is the same in the three runs: 0 over fixtures/, not 0 over
    the flipped fixture;
  - the summary line is the last non-empty line of each output, and counts the
    fixtures of the folder;
  - the two verifiers' lines are the same in each of the three;
  - a program started the same way sees a terminal in the terminal runs and in
    no other, so that those runs are what they are called.

Where the pty module cannot open a pseudo-terminal, the terminal's cases are
skipped with the reason, and the file's and the pipe's still run. A verifier
that prints differently to a terminal is for a person to judge: these tests are
not to be loosened to fit it.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_stdout_kinds.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import islice
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
FLIPPED = "cgt-compact-valid.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
# Programs that print whether their standard output is a terminal.
PROBES = {
    "node": ["node", "-e", "console.log(process.stdout.isTTY === true ? 'terminal' : 'other')"],
    "python": [sys.executable, "-c", "import sys; print('terminal' if sys.stdout.isatty() else 'other')"],
}
FILE = "file"
PIPE = "pipe"
TERMINAL = "terminal"
KINDS = (FILE, PIPE, TERMINAL)
PASSING = "fixtures"
FAILING = "flipped fixture"
# A terminal sends a line feed as a carriage return and a line feed. The macOS
# one, when its queue fills between the two, sends the carriage return again,
# whatever program is writing. So a carriage return that a verifier itself put
# before a line feed, which a terminal does not show, is not seen here.
TERMINAL_LINE_END = re.compile(rb"\r+\n")
TIMEOUT_SECONDS = 120
MAX_DIFF_LINES = 40


class Run(NamedTuple):
    exit_code: int
    stdout: bytes
    stderr: bytes

    @property
    def lines(self) -> list[str]:
        return self.stdout.decode("utf-8", "backslashreplace").split("\n")

    def report(self) -> str:
        return f"exit {self.exit_code}\nstdout ends: {self.stdout[-600:]!r}\nstderr ends: {self.stderr[-2000:]!r}"


def terminal_unavailable() -> str | None:
    """Why the pty module cannot open a pseudo-terminal here, or None when it can."""
    try:
        import pty

        for end in pty.openpty():
            os.close(end)
    except (ImportError, AttributeError, OSError) as exc:
        return f"the pty module cannot open a pseudo-terminal on {sys.platform}: {exc!r}"
    return None


def environment() -> dict[str, str]:
    """A terminal user's environment, the same for the three kinds.

    TERM names a terminal with colours, and no variable turns colours on or off,
    so that a verifier that colours its output for a terminal is seen to do so.
    """
    unset = ("NO_COLOR", "FORCE_COLOR", "PYTHON_COLORS", "NODE_DISABLE_COLORS", "CI")
    kept = {name: value for name, value in os.environ.items() if name not in unset}
    # No bytecode, so that Python writes no __pycache__ in the repository.
    return {**kept, "TERM": "xterm-256color", "PYTHONDONTWRITEBYTECODE": "1"}


def start(command: list[str], stdout: int) -> subprocess.CompletedProcess[bytes]:
    """Runs `command` to its end with its standard output `stdout`; it is killed at the timeout."""
    return subprocess.run(
        command,
        cwd=REPO_ROOT,
        env=environment(),
        stdin=subprocess.DEVNULL,
        stdout=stdout,
        stderr=subprocess.PIPE,
        timeout=TIMEOUT_SECONDS,
    )


def run_to_file(command: list[str]) -> Run:
    with tempfile.TemporaryDirectory(prefix="aap-stdout-kinds-") as tmp:
        output = Path(tmp) / "stdout.txt"
        with output.open("wb") as stdout:
            done = start(command, stdout.fileno())
        return Run(done.returncode, output.read_bytes(), done.stderr)


def run_to_pipe(command: list[str]) -> Run:
    done = start(command, subprocess.PIPE)
    return Run(done.returncode, done.stdout, done.stderr)


def run_to_terminal(command: list[str]) -> Run:
    import pty
    import termios

    chunks: list[bytes] = []

    def read_to_end() -> None:
        while True:
            try:
                chunk = os.read(master, 65536)
            except OSError:  # how Linux reports that the other end is closed
                return
            if not chunk:  # how macOS does
                return
            chunks.append(chunk)

    master, slave = pty.openpty()
    try:
        reader = threading.Thread(target=read_to_end, daemon=True)
        reader.start()
        try:
            done = start(command, slave)
            # This process holds the terminal open until all of it is read:
            # closing it may drop what is still queued.
            termios.tcdrain(slave)
        finally:
            os.close(slave)
            reader.join(TIMEOUT_SECONDS)
        if reader.is_alive():
            raise AssertionError("the terminal's output did not end after the program did")
    finally:
        os.close(master)
    return Run(done.returncode, TERMINAL_LINE_END.sub(b"\n", b"".join(chunks)), done.stderr)


RUNNERS = {FILE: run_to_file, PIPE: run_to_pipe, TERMINAL: run_to_terminal}


def difference(name: str, lines: list[str], other_name: str, other_lines: list[str]) -> str:
    """The lines that differ, as Python literals so that an escape sequence shows."""
    diff = difflib.unified_diff(
        [repr(line) for line in lines], [repr(line) for line in other_lines], name, other_name, n=0, lineterm=""
    )
    return f"{name} and {other_name} differ:\n" + "\n".join(islice(diff, MAX_DIFF_LINES))


class StdoutKindsTest(unittest.TestCase):
    no_terminal: str | None
    fixture_counts: dict[str, int]
    runs: dict[tuple[str, str, str], Run]

    @classmethod
    def setUpClass(cls) -> None:
        cls.no_terminal = terminal_unavailable()
        tmp = tempfile.TemporaryDirectory(prefix="aap-stdout-kinds-")
        cls.addClassCleanup(tmp.cleanup)
        failing = Path(tmp.name) / "fixtures"
        failing.mkdir()
        fixture = json.loads((FIXTURES / FLIPPED).read_bytes())
        if fixture["expected"]["verifyResult"] != "ACCEPT":
            raise AssertionError(f"{FLIPPED} is expected to pin ACCEPT, so that REJECT flips it")
        fixture["expected"]["verifyResult"] = "REJECT"
        (failing / FLIPPED).write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")

        folders = {PASSING: FIXTURES, FAILING: failing}
        cls.fixture_counts = {name: len(list(folder.glob("*.json"))) for name, folder in folders.items()}
        with ThreadPoolExecutor(max_workers=4) as pool:
            started = {
                (verifier, name, kind): pool.submit(RUNNERS[kind], [*command, str(folder)])
                for verifier, command in COMMANDS.items()
                for name, folder in folders.items()
                for kind in KINDS
                if kind != TERMINAL or cls.no_terminal is None
            }
            cls.runs = {key: future.result() for key, future in started.items()}

    def need(self, kind: str) -> None:
        """Skips the test, or the subtest it is called in, when `kind` cannot be had here."""
        if kind == TERMINAL and self.no_terminal is not None:
            self.skipTest(self.no_terminal)

    def test_terminal_runs_are_on_a_terminal(self) -> None:
        for name, probe in PROBES.items():
            for kind in KINDS:
                with self.subTest(program=name, stdout=kind):
                    self.need(kind)
                    run = RUNNERS[kind](probe)
                    self.assertEqual(run.stdout, b"terminal\n" if kind == TERMINAL else b"other\n", run.report())

    def test_each_verifier_prints_the_same_lines_to_all_three(self) -> None:
        for verifier in COMMANDS:
            for folder in (PASSING, FAILING):
                for kind in (PIPE, TERMINAL):
                    with self.subTest(verifier=verifier, folder=folder, stdout=kind):
                        self.need(kind)
                        file, other = self.runs[verifier, folder, FILE], self.runs[verifier, folder, kind]
                        self.assertTrue(
                            file.lines == other.lines, difference(FILE, file.lines, kind, other.lines)
                        )

    def test_exit_code_is_the_same_on_all_three(self) -> None:
        for verifier in COMMANDS:
            for folder in (PASSING, FAILING):
                file = self.runs[verifier, folder, FILE]
                for kind in KINDS:
                    with self.subTest(verifier=verifier, folder=folder, stdout=kind):
                        self.need(kind)
                        run = self.runs[verifier, folder, kind]
                        if folder == PASSING:
                            self.assertEqual(run.exit_code, 0, run.report())
                        else:
                            self.assertNotEqual(run.exit_code, 0, run.report())
                        self.assertEqual(run.exit_code, file.exit_code, run.report())

    def test_summary_line_is_the_last_line(self) -> None:
        for verifier in COMMANDS:
            for folder, count in self.fixture_counts.items():
                passes, fails = (count, 0) if folder == PASSING else (0, count)
                for kind in KINDS:
                    with self.subTest(verifier=verifier, folder=folder, stdout=kind):
                        self.need(kind)
                        run = self.runs[verifier, folder, kind]
                        self.assertEqual(
                            [line for line in run.lines if line.strip()][-1:],
                            [f"summary: {passes} pass, {fails} fail ({count} fixtures)"],
                            run.report(),
                        )

    def test_both_verifiers_print_the_same_lines(self) -> None:
        for folder in (PASSING, FAILING):
            for kind in KINDS:
                with self.subTest(folder=folder, stdout=kind):
                    self.need(kind)
                    node, python = self.runs["node", folder, kind], self.runs["python", folder, kind]
                    self.assertTrue(
                        node.lines == python.lines, difference("node", node.lines, "python", python.lines)
                    )


if __name__ == "__main__":
    unittest.main()
