#!/usr/bin/env python3
"""Tests which stream both verifiers write to, and their exit code, when a run cannot read its fixtures.

A pipeline that runs a verifier keeps standard output as the report and watches
standard error and the exit code. scripts/test_verifier_stdout_stderr_split.py
and scripts/test_failing_run_streams.py hold the streams of a passing and of a
failing run; these tests hold those of a run that cannot read what it was given.

Three cases are built in a temporary folder outside the repository:

  - `missing-path`: a path that does not exist;
  - `unparseable`: a folder whose only file is a .json file that is not JSON;
  - `no-expected`: a folder whose only file is a copy of SOURCE without its
    `expected` member.

What each verifier did on them when this test was written: on `missing-path`
both the Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) exited 2, with an error line on standard error and
nothing on standard output; on the other two both exited 1, with a FAIL entry
and the summary line on standard output and nothing on standard error.

Each verifier is run once on each case, with the two streams captured
separately, as bytes. For each verifier and each case:

  1. the exit code is not 0;
  2. no line of standard output begins with PASS;
  3. neither stream holds a Python traceback or a frame of a Node stack.

For each case, across the two verifiers:

  4. the exit code is the same;
  5. the streams that carry output are the same, and there is at least one;
  6. the standard output lines are the same.

Point 6 does not hold for `unparseable`, where the FAIL entry quotes the JSON
parser of each runtime. It is kept there as an expected failure, and beside it
the lines are held to be the same but for the parser's words.

The text on standard error is not compared: the two runtimes word system errors
differently.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_error_run_streams.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE = REPO_ROOT / "fixtures" / "cgt-compact-valid.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
TIMEOUT_SECONDS = 120

MISSING_PATH = "missing-path"
UNPARSEABLE = "unparseable"
NO_EXPECTED = "no-expected"
CASES = [MISSING_PATH, UNPARSEABLE, NO_EXPECTED]
# An object that is never closed.
NOT_JSON = '{"fixtureType": "cgt",\n'

# A Python traceback's header, or a frame of a Node stack ("    at main (file:///...)").
STACK_TRACE = re.compile(r"Traceback|^\s+at \S", re.MULTILINE)
# What the JSON parser said, in the entry of a file that could not be loaded.
LOAD_ERROR = re.compile(r"\(load error: .+\)$")


def run_verifier(verifier: str, path: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [*COMMANDS[verifier], str(path)],
        cwd=REPO_ROOT,
        # No bytecode, so that Python writes no __pycache__ in the repository.
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=TIMEOUT_SECONDS,
    )


def text_of(stream: bytes) -> str:
    return stream.decode("utf-8", errors="replace")


def lines_of(stream: bytes) -> list[str]:
    return text_of(stream).split("\n")


def build_cases(root: Path) -> None:
    """Writes the folders of the cases in `root`; the path of MISSING_PATH is left absent."""
    (root / UNPARSEABLE).mkdir()
    (root / UNPARSEABLE / "not-json.json").write_text(NOT_JSON, encoding="utf-8")
    fixture = json.loads(SOURCE.read_bytes())
    del fixture["expected"]
    (root / NO_EXPECTED).mkdir()
    (root / NO_EXPECTED / SOURCE.name).write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")


class ErrorRunStreamsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-error-run-streams-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        build_cases(cls.root)
        cls.runs = {(verifier, case): run_verifier(verifier, cls.root / case) for case in CASES for verifier in COMMANDS}

    def describe(self, verifier: str, case: str) -> str:
        run = self.runs[verifier, case]
        return (
            f"the {verifier} verifier on {case}: exit {run.returncode}\n"
            f"stdout: {run.stdout!r}\nstderr: {run.stderr!r}"
        )

    def assert_ends_as_an_error(self, verifier: str, case: str) -> None:
        run = self.runs[verifier, case]
        said = self.describe(verifier, case)
        with self.subTest("the exit code is not 0"):
            self.assertNotEqual(run.returncode, 0, said)
        with self.subTest("no line of standard output begins with PASS"):
            self.assertEqual([line for line in lines_of(run.stdout) if line.startswith("PASS")], [], said)
        with self.subTest("neither stream holds a stack trace"):
            self.assertNotRegex(text_of(run.stdout), STACK_TRACE, said)
            self.assertNotRegex(text_of(run.stderr), STACK_TRACE, said)

    def assert_same_exit_code_and_streams(self, case: str) -> None:
        node, python = self.runs["node", case], self.runs["python", case]
        said = f"{self.describe('node', case)}\n{self.describe('python', case)}"
        with self.subTest("the two verifiers' exit codes"):
            self.assertEqual(node.returncode, python.returncode, said)
        with self.subTest("the streams the two verifiers write to"):
            self.assertEqual(
                {"stdout": node.stdout != b"", "stderr": node.stderr != b""},
                {"stdout": python.stdout != b"", "stderr": python.stderr != b""},
                said,
            )
            self.assertTrue(node.stdout or node.stderr, said)

    def assert_same_stdout_lines(self, case: str) -> None:
        self.assertEqual(lines_of(self.runs["node", case].stdout), lines_of(self.runs["python", case].stdout))

    def test_cases_are_what_their_names_say(self) -> None:
        self.assertNotIn(REPO_ROOT, [self.root.resolve(), *self.root.resolve().parents])
        self.assertFalse((self.root / MISSING_PATH).exists())
        [not_json] = (self.root / UNPARSEABLE).iterdir()
        self.assertEqual(not_json.suffix, ".json")
        with self.assertRaises(json.JSONDecodeError):
            json.loads(not_json.read_bytes())
        [no_expected] = (self.root / NO_EXPECTED).iterdir()
        source = json.loads(SOURCE.read_bytes())
        self.assertEqual({**json.loads(no_expected.read_bytes()), "expected": source["expected"]}, source)
        self.assertNotIn("expected", json.loads(no_expected.read_bytes()))

    def test_node_missing_path(self) -> None:
        self.assert_ends_as_an_error("node", MISSING_PATH)

    def test_python_missing_path(self) -> None:
        self.assert_ends_as_an_error("python", MISSING_PATH)

    def test_node_unparseable(self) -> None:
        self.assert_ends_as_an_error("node", UNPARSEABLE)

    def test_python_unparseable(self) -> None:
        self.assert_ends_as_an_error("python", UNPARSEABLE)

    def test_node_no_expected(self) -> None:
        self.assert_ends_as_an_error("node", NO_EXPECTED)

    def test_python_no_expected(self) -> None:
        self.assert_ends_as_an_error("python", NO_EXPECTED)

    def test_same_exit_code_and_streams_on_missing_path(self) -> None:
        self.assert_same_exit_code_and_streams(MISSING_PATH)

    def test_same_exit_code_and_streams_on_unparseable(self) -> None:
        self.assert_same_exit_code_and_streams(UNPARSEABLE)

    def test_same_exit_code_and_streams_on_no_expected(self) -> None:
        self.assert_same_exit_code_and_streams(NO_EXPECTED)

    def test_same_stdout_lines_on_missing_path(self) -> None:
        self.assert_same_stdout_lines(MISSING_PATH)

    def test_same_stdout_lines_on_no_expected(self) -> None:
        self.assert_same_stdout_lines(NO_EXPECTED)

    # The FAIL entry of a file that is not JSON ends with "(load error: ...)",
    # and each verifier puts there what its own runtime's parser said. The Node
    # verifier prints the message of JSON.parse, such as "Expected
    # double-quoted property name in JSON at position 23 (line 2 column 1)";
    # the Python verifier prints that of json.loads, such as "Expecting property
    # name enclosed in double quotes: line 2 column 1 (char 23)". The wording
    # also changes with the version of each runtime.
    @unittest.expectedFailure
    def test_same_stdout_lines_on_unparseable(self) -> None:
        self.assert_same_stdout_lines(UNPARSEABLE)

    def test_same_stdout_lines_on_unparseable_but_for_the_parser_message(self) -> None:
        masked = {}
        for verifier in COMMANDS:
            lines = lines_of(self.runs[verifier, UNPARSEABLE].stdout)
            self.assertEqual(
                sum(bool(LOAD_ERROR.search(line)) for line in lines), 1, self.describe(verifier, UNPARSEABLE)
            )
            masked[verifier] = [LOAD_ERROR.sub("(load error: ...)", line) for line in lines]
        self.assertEqual(masked["node"], masked["python"])


if __name__ == "__main__":
    unittest.main()
