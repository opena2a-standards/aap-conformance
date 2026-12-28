#!/usr/bin/env python3
"""Tests of the exit status of the two verifier command lines.

The README tells a user to run `node verifiers/node/verify.mjs fixtures` and
`python3 verifiers/python/verify.py fixtures`, and the repository's check relies
on the exit status of those two commands. A verifier that exits 0 when a vector
fails, or when it is pointed at a folder with no fixtures, lets a pipeline pass
with nothing verified. These tests run each verifier as a subprocess and check,
for both of them, that:

  - over the committed fixtures folder it exits 0 and prints a summary line that
    counts every fixture as a pass;
  - over a temporary folder holding a copy of fixtures/ait-compact-valid.json
    whose token signature has been altered while `expected` still says ACCEPT,
    it prints a FAIL entry for that file and does not exit 0 (the unaltered copy
    in the same kind of folder passes, so the altered signature is the cause);
  - over an empty temporary folder, and over a path that does not exist, it does
    not exit 0, prints no PASS entry and no summary of a passing run, and prints
    neither a Python traceback nor an uncaught Node stack.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The Node tests need node on PATH and the Node dependency installed
(`npm install`); the Python tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them. Each is skipped without what it needs.

Usage:
    python3 scripts/test_verifier_exit_status.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
NODE_VERIFY = REPO_ROOT / "verifiers" / "node" / "verify.mjs"
PYTHON_VERIFY = REPO_ROOT / "verifiers" / "python" / "verify.py"
FIXTURES = REPO_ROOT / "fixtures"
VALID_FIXTURE = FIXTURES / "ait-compact-valid.json"
NODE = shutil.which("node")
NODE_DEPENDENCY = REPO_ROOT / "node_modules" / "@noble" / "post-quantum" / "package.json"
MISSING = [name for name in ("cryptography", "dilithium_py") if importlib.util.find_spec(name) is None]

SUMMARY = re.compile(r"^summary: (\d+) pass, (\d+) fail \((\d+) fixtures\)$")
# What an uncaught error leaves in the output: Python's traceback header, a
# frame of a Node stack ("    at main (file:///...)") and the "Node.js v..."
# line Node prints after an uncaught error.
TRACEBACK = "Traceback (most recent call last)"
NODE_STACK_FRAME = re.compile(r"^\s+at \S", re.MULTILINE)
NODE_UNCAUGHT = re.compile(r"^Node\.js v\d", re.MULTILINE)


def with_altered_signature(token: str) -> str:
    """`token`, a compact JWS, with the first character of its signature replaced."""
    header, payload, signature = token.split(".")
    replacement = "A" if signature[0] != "A" else "B"
    return ".".join((header, payload, replacement + signature[1:]))


def report(proc: subprocess.CompletedProcess[str]) -> str:
    return f"exit {proc.returncode}\nstdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-2000:]}"


class ExitStatusCases:
    """The cases, run by one subclass per verifier, which sets `command`."""

    command: list[str]

    def run_verifier(self, path: Path | str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [*self.command, str(path)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=300,
        )

    def summaries(self, proc: subprocess.CompletedProcess[str]) -> list[tuple[int, int, int]]:
        """The (pass, fail, fixtures) counts of each summary line `proc` printed."""
        matches = (SUMMARY.match(line) for line in proc.stdout.splitlines())
        return [tuple(int(count) for count in match.groups()) for match in matches if match]

    def assert_no_uncaught_error(self, proc: subprocess.CompletedProcess[str]) -> None:
        output = proc.stdout + "\n" + proc.stderr
        self.assertNotIn(TRACEBACK, output, report(proc))
        self.assertIsNone(NODE_STACK_FRAME.search(output), report(proc))
        self.assertIsNone(NODE_UNCAUGHT.search(output), report(proc))

    def assert_nothing_verified(self, proc: subprocess.CompletedProcess[str]) -> None:
        """`proc` did not exit 0, reported no pass, and stopped on an error it reported itself."""
        self.assertNotEqual(proc.returncode, 0, report(proc))
        # A negative status is a signal, and Node exits 1 on an uncaught error
        # only after printing its stack, which the next lines look for.
        self.assertGreater(proc.returncode, 0, report(proc))
        self.assert_no_uncaught_error(proc)
        self.assertEqual([line for line in proc.stdout.splitlines() if line.startswith("PASS")], [], report(proc))
        self.assertEqual([counts for counts in self.summaries(proc) if counts[0] > 0], [], report(proc))
        self.assertTrue(proc.stderr.strip(), f"no message says why nothing was verified\n{report(proc)}")

    def test_committed_fixtures_exit_zero_with_a_summary_line(self) -> None:
        fixtures = sorted(FIXTURES.glob("*.json"))
        self.assertTrue(fixtures, f"no fixtures under {FIXTURES}")
        proc = self.run_verifier(FIXTURES)
        self.assertEqual(proc.returncode, 0, report(proc))
        self.assertEqual(self.summaries(proc), [(len(fixtures), 0, len(fixtures))], report(proc))
        self.assertEqual(proc.stdout.splitlines()[-1:], [f"summary: {len(fixtures)} pass, 0 fail ({len(fixtures)} fixtures)"])
        self.assertEqual([line for line in proc.stdout.splitlines() if line.startswith("FAIL")], [], report(proc))
        self.assert_no_uncaught_error(proc)

    def test_altered_signature_with_expected_accept_fails_and_exits_nonzero(self) -> None:
        committed = VALID_FIXTURE.read_bytes()
        fixture = json.loads(committed.decode("utf-8"))
        self.assertEqual(fixture["expected"]["verifyResult"], "ACCEPT")
        with tempfile.TemporaryDirectory() as tmp:
            unaltered_dir = Path(tmp) / "unaltered"
            altered_dir = Path(tmp) / "altered"
            unaltered_dir.mkdir()
            altered_dir.mkdir()
            unaltered = unaltered_dir / VALID_FIXTURE.name
            unaltered.write_bytes(committed)

            altered_fixture = dict(fixture, token=with_altered_signature(fixture["token"]))
            self.assertNotEqual(altered_fixture["token"], fixture["token"])
            self.assertEqual(altered_fixture["expected"], {"verifyResult": "ACCEPT"})
            altered = altered_dir / VALID_FIXTURE.name
            altered.write_text(json.dumps(altered_fixture, indent=2) + "\n", encoding="utf-8")

            control = self.run_verifier(unaltered_dir)
            proc = self.run_verifier(altered_dir)

        # The copy with the committed signature passes, so the folder and the
        # copying are not what fails the altered one.
        self.assertEqual(control.returncode, 0, report(control))
        self.assertEqual(self.summaries(control), [(1, 0, 1)], report(control))

        lines = proc.stdout.splitlines()
        self.assertIn(f"FAIL  {altered}  [ait]", lines, report(proc))
        self.assertEqual([line for line in lines if line.startswith("PASS")], [], report(proc))
        self.assertIn("       expected: ACCEPT", lines, report(proc))
        observed = [line for line in lines if line.startswith("       observed: ")]
        self.assertEqual(len(observed), 1, report(proc))
        self.assertIn("REJECT", observed[0], report(proc))
        self.assertEqual(self.summaries(proc), [(0, 1, 1)], report(proc))
        self.assertNotEqual(proc.returncode, 0, report(proc))
        self.assert_no_uncaught_error(proc)
        self.assertEqual(VALID_FIXTURE.read_bytes(), committed, "the test changed the committed fixture")

    def test_empty_folder_exits_nonzero_without_an_uncaught_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(list(Path(tmp).iterdir()), [])
            proc = self.run_verifier(tmp)
        self.assert_nothing_verified(proc)

    def test_folder_without_a_json_file_exits_nonzero_without_an_uncaught_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "README.txt").write_text("not a fixture\n", encoding="utf-8")
            proc = self.run_verifier(tmp)
        self.assert_nothing_verified(proc)

    def test_missing_path_exits_nonzero_without_an_uncaught_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "no-such-folder"
            self.assertFalse(missing.exists())
            proc = self.run_verifier(missing)
        self.assert_nothing_verified(proc)


@unittest.skipIf(NODE is None, "node is not on PATH")
@unittest.skipUnless(NODE_DEPENDENCY.is_file(), "the Node dependency is not installed (run npm install)")
class NodeVerifierExitStatusTest(ExitStatusCases, unittest.TestCase):
    """node verifiers/node/verify.mjs <path>"""

    command = [str(NODE), str(NODE_VERIFY)]


@unittest.skipIf(MISSING, f"the Python verifier's dependencies are not installed: {', '.join(MISSING)}")
class PythonVerifierExitStatusTest(ExitStatusCases, unittest.TestCase):
    """python3 verifiers/python/verify.py <path>"""

    command = [sys.executable, str(PYTHON_VERIFY)]


if __name__ == "__main__":
    unittest.main()
