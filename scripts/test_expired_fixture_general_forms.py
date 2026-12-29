#!/usr/bin/env python3
"""Tests that the fixture set pins an expired CGT in JWS General JSON and in hybrid form, as in compact form.

fixtures/cgt-compact-expired.json is the valid compact CGT with the verifier
clock one second past the token's exp. A verifier that checks exp on its
compact path and skips it on its General JSON or hybrid path rejects that one
and accepts an expired token in the other forms. For each of the two forms
these tests check that fixtures/<form>-expired.json

  - is fixtures/<form>-valid.json with the clock alone changed: the token, the
    keys, the path policy and the schema flags are the valid fixture's, which
    both verifiers accept, so every signature verifies and expiry is the sole
    defect;
  - carries the suites of its form, one signature entry each;
  - has the clock and the `expected` of the compact fixture, past the exp of
    its own token;
  - is reported by each reference verifier as a PASS with a reject of that
    category observed, for that exp.

That the two are listed in MANIFEST.sha256, conformance.json and docs/scope.md
is held for every fixture by test_manifest_pins.py and
test_conformance_profile.py. fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_expired_fixture_general_forms.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
COMPACT_EXPIRED = "cgt-compact-expired"
# The suites of the signature entries of each form, in their order.
FORMS = {
    "cgt-general": ["EdDSA", "EdDSA"],
    "cgt-hybrid-general": ["EdDSA", "ML-DSA-65"],
}
# The members that say what a fixture is, and so differ from the valid fixture's.
OWN_MEMBERS = {"name", "description", "spec", "expected"}
COMMANDS = {
    "node": ["node", "verifiers/node/verify.mjs", "fixtures"],
    "python": [sys.executable, "verifiers/python/verify.py", "fixtures"],
}


def load(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def decode(segment: str) -> dict:
    """The JSON object of a base64url segment, read without verifying it."""
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def without_clock(fixture: dict) -> dict:
    """`fixture` without its own members and without the verifier clock."""
    members = {member: value for member, value in fixture.items() if member not in OWN_MEMBERS}
    state = dict(members["verifierState"])
    del state["clockNumericDate"]
    return {**members, "verifierState": state}


class ExpiredGeneralFormsTest(unittest.TestCase):
    def test_only_the_clock_differs_from_the_valid_fixture(self) -> None:
        for form in FORMS:
            with self.subTest(form=form):
                expired, valid = load(f"{form}-expired"), load(f"{form}-valid")
                self.assertEqual(valid["expected"], {"verifyResult": "ACCEPT"})
                self.assertEqual(list(expired), list(valid))
                self.assertEqual(without_clock(expired), without_clock(valid))

    def test_the_signature_entries_are_those_of_the_form(self) -> None:
        for form, suites in FORMS.items():
            with self.subTest(form=form):
                expired = load(f"{form}-expired")
                self.assertEqual(expired["tokenForm"], "general")
                entries = expired["tokenGeneral"]["signatures"]
                self.assertEqual([decode(entry["protected"])["alg"] for entry in entries], suites)

    def test_clock_and_expected_are_those_of_the_compact_fixture(self) -> None:
        compact = load(COMPACT_EXPIRED)
        clock = compact["verifierState"]["clockNumericDate"]
        self.assertEqual(compact["expected"]["rejectCategory"], "EXPIRED")
        for form in FORMS:
            with self.subTest(form=form):
                expired = load(f"{form}-expired")
                self.assertEqual(expired["expected"], compact["expected"])
                self.assertEqual(expired["verifierState"]["clockNumericDate"], clock)
                exp = decode(expired["tokenGeneral"]["payload"])["exp"]
                self.assertEqual(clock, exp + 1)
                self.assertLess(load(f"{form}-valid")["verifierState"]["clockNumericDate"], exp)

    def test_both_verifiers_report_a_pass_with_the_reject_observed(self) -> None:
        for verifier, command in COMMANDS.items():
            run = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, encoding="utf-8", timeout=300)
            self.assertEqual(run.returncode, 0, run.stderr[-2000:])
            lines = run.stdout.splitlines()
            for form in FORMS:
                with self.subTest(verifier=verifier, form=form):
                    first = f"PASS  fixtures/{form}-expired.json  [cgt]"
                    self.assertIn(first, lines)
                    at = lines.index(first)
                    exp = decode(load(f"{form}-expired")["tokenGeneral"]["payload"])["exp"]
                    self.assertEqual(lines[at + 1], "       expected: REJECT [EXPIRED]")
                    self.assertTrue(lines[at + 2].startswith("       observed: REJECT[EXPIRED: "), lines[at + 2])
                    self.assertIn(f"exp {exp} ", lines[at + 2])


if __name__ == "__main__":
    unittest.main()
