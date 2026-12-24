#!/usr/bin/env python3
"""Tests that both reference verifiers read a verifierState without members, and null keys, the same way.

Each case takes a committed fixture and rewrites verifierState, or its `keys`
member, as JSON text. The Python verifier and the Node verifier are run as
command-line programs on the same file, and these tests check that:

  - a null, string, number or boolean verifierState has no clock, so both
    print REJECT with category CLOCK_INVALID, as they do when it is absent;
  - null keys are an empty key set, so both print REJECT with category
    UNKNOWN_KEY, as they do when `keys` is absent;
  - an array verifierState, and keys that are a number or a boolean, are a
    verify error in both: a FAIL line and no observed result.

The rewritten fixtures are written to a temporary directory. The tests need
the Python verifier's dependencies (verifiers/python/requirements.txt)
installed for the interpreter that runs them, node on PATH and the Node
dependency installed (`npm install`), and are skipped without them.

Usage:
    python3 scripts/test_verifier_state_input.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
VERIFY = REPO_ROOT / "verifiers" / "python" / "verify.py"
NODE_VERIFY = REPO_ROOT / "verifiers" / "node" / "verify.mjs"
NODE = shutil.which("node")
NODE_DEPENDENCY = REPO_ROOT / "node_modules" / "@noble" / "post-quantum" / "package.json"
MISSING = [name for name in ("cryptography", "dilithium_py") if importlib.util.find_spec(name) is None]

# Accepted as committed, so the rewritten member is what rejects them: one
# fixture of each token form.
CONTROLS = ("cgt-compact-valid", "cgt-general-valid")

# Not JSON text: the case that removes the member.
ABSENT = "absent"
VERIFIER_STATE_CASES = {
    ABSENT: "CLOCK_INVALID",
    "null": "CLOCK_INVALID",
    '""': "CLOCK_INVALID",
    '"state"': "CLOCK_INVALID",
    "0": "CLOCK_INVALID",
    "5": "CLOCK_INVALID",
    "1.5": "CLOCK_INVALID",
    "true": "CLOCK_INVALID",
    "false": "CLOCK_INVALID",
}
KEYS_CASES = {
    ABSENT: "UNKNOWN_KEY",
    "null": "UNKNOWN_KEY",
    "[]": "UNKNOWN_KEY",
}
VERIFIER_STATE_ERRORS = ("[]", "[1]")
KEYS_ERRORS = ("0", "5", "true", "false")

OBSERVED = "       observed: "


def rewritten(name: str, member: str, text: str) -> dict:
    """The fixture `name` with verifierState, or its `keys`, set to the JSON text `text`."""
    fixture = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    parent = fixture["verifierState"] if member == "keys" else fixture
    del parent[member]
    if text != ABSENT:
        parent[member] = json.loads(text)
    return fixture


@unittest.skipIf(MISSING, f"the Python verifier's dependencies are not installed: {', '.join(MISSING)}")
@unittest.skipUnless(NODE, "node is not on PATH")
@unittest.skipUnless(NODE_DEPENDENCY.is_file(), "the Node dependency is not installed; run npm install")
class VerifierStateInputTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "fixture.json"

    def run_both(self, fixture: dict) -> dict[str, str]:
        """The standard output of each verifier's CLI on `fixture`."""
        self.path.write_text(json.dumps(fixture), encoding="utf-8")
        output = {}
        for verifier, command in (("node", [NODE, str(NODE_VERIFY)]), ("python", [sys.executable, str(VERIFY)])):
            proc = subprocess.run([*command, str(self.path)], capture_output=True, encoding="utf-8", timeout=60)
            self.assertEqual(proc.stderr, "", verifier)
            output[verifier] = proc.stdout
        return output

    def assert_rejects(self, member: str, cases: dict[str, str]) -> None:
        for control in CONTROLS:
            for text, category in cases.items():
                with self.subTest(fixture=control, **{member: text}):
                    output = self.run_both(rewritten(control, member, text))
                    self.assertIn(f"{OBSERVED}REJECT[{category}: ", output["node"])
                    self.assertEqual(output["python"], output["node"])

    def assert_verify_error(self, member: str, cases: tuple[str, ...]) -> None:
        for text in cases:
            with self.subTest(**{member: text}):
                # The error's wording is each language's own.
                for verifier, stdout in self.run_both(rewritten(CONTROLS[0], member, text)).items():
                    self.assertIn("(verify error: ", stdout, verifier)
                    self.assertNotIn(OBSERVED, stdout, verifier)

    def test_controls_are_accepted(self) -> None:
        for control in CONTROLS:
            with self.subTest(fixture=control):
                output = self.run_both(json.loads((FIXTURES / f"{control}.json").read_text(encoding="utf-8")))
                self.assertIn(f"{OBSERVED}ACCEPT\n", output["node"])
                self.assertEqual(output["python"], output["node"])

    def test_verifier_state_without_members_rejects_clock_invalid(self) -> None:
        self.assert_rejects("verifierState", VERIFIER_STATE_CASES)

    def test_null_keys_reject_unknown_key(self) -> None:
        self.assert_rejects("keys", KEYS_CASES)

    def test_array_verifier_state_is_a_verify_error(self) -> None:
        self.assert_verify_error("verifierState", VERIFIER_STATE_ERRORS)

    def test_number_or_boolean_keys_are_a_verify_error(self) -> None:
        self.assert_verify_error("keys", KEYS_ERRORS)


if __name__ == "__main__":
    unittest.main()
