#!/usr/bin/env python3
"""Tests that every token type has a must-reject fixture, and of the bad-signature and unknown-alg ones.

The README says the suite holds the valid AIT, CGT, DA and BAC tokens and
single-defect must-reject variants. A token type whose fixtures all expect
ACCEPT shows an implementer no token of that type to refuse, so a verifier
that accepts every such token passes the suite. Three sets of checks:

  - every `fixtureType` under fixtures/ has at least one fixture that expects
    ACCEPT and at least one that expects REJECT;
  - fixtures/<type>-compact-bad-signature.json, for the types AIT, DA and BAC,
    is the valid token of that type with one defect: its protected header,
    claim set and verifier inputs (`verifierState` and, on the DA, the
    `delegation` with the delegator's token) are those of
    fixtures/<type>-compact-valid.json, its signature is a 64-byte Ed25519
    signature that does not verify under the key `verifierState.keys` gives
    for the header's `kid`, its `expected` is the one
    fixtures/cgt-compact-bad-signature.json carries, and each reference
    verifier, run over fixtures/ as the README says, reports it as a PASS with
    a reject of that category observed;
  - fixtures/<type>-compact-unknown-alg.json, for the same three types, is the
    valid token of that type with one defect: its protected header is the
    valid one with `alg` replaced by the unlisted value
    fixtures/cgt-compact-unknown-alg.json declares, its claim set and verifier
    inputs are those of fixtures/<type>-compact-valid.json, its signature
    verifies under the key `verifierState.keys` gives for the header's `kid`
    (so a verifier that skips the alg check accepts the token), its `expected`
    and `headerSchemaValid` are the ones fixtures/cgt-compact-unknown-alg.json
    carries, and each reference verifier reports it as a PASS with a reject of
    that category observed.

fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_reject_fixture_per_token_type.py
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
CGT_BAD_SIGNATURE = "cgt-compact-bad-signature.json"
CGT_UNKNOWN_ALG = "cgt-compact-unknown-alg.json"
# The two commands of the README's first block, run from the repository root.
COMMANDS = {
    "node": ["node", "verifiers/node/verify.mjs", "fixtures"],
    "python": [sys.executable, "verifiers/python/verify.py", "fixtures"],
}


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def entry(stdout: str, name: str) -> list[str]:
    """The three lines of the report `stdout` that give the entry of fixtures/<name>, or fewer."""
    lines = stdout.splitlines()
    for index, line in enumerate(lines):
        if line.split("  ")[1:2] == [f"fixtures/{name}"]:
            return lines[index : index + 3]
    return []


class RejectFixturePerTokenTypeTest(unittest.TestCase):
    def test_every_token_type_has_an_accept_and_a_reject_fixture(self) -> None:
        outcomes: dict[str, set[str]] = {}
        for path in sorted(FIXTURES.glob("*.json")):
            fixture = json.loads(path.read_text(encoding="utf-8"))
            outcomes.setdefault(fixture["fixtureType"], set()).add(fixture["expected"]["verifyResult"])
        self.assertTrue(outcomes, f"no fixture under {FIXTURES}")
        for fixture_type, found in sorted(outcomes.items()):
            for outcome in ("ACCEPT", "REJECT"):
                with self.subTest(fixtureType=fixture_type, outcome=outcome):
                    self.assertIn(outcome, found, f"no {fixture_type} fixture expects {outcome}")


class SingleDefectFixtureChecks:
    """What the checks of one type's single-defect fixture share; a subclass names the defect and the type."""

    fixture_type: str
    defect: str

    def setUp(self) -> None:
        self.name = f"{self.fixture_type}-compact-{self.defect}.json"
        self.assertTrue((FIXTURES / self.name).is_file(), f"fixtures/{self.name} does not exist")
        self.fixture = load(self.name)
        self.valid = load(f"{self.fixture_type}-compact-valid.json")

    def verifier_key(self, header: str):
        """The Ed25519 key `verifierState.keys` gives for the `kid` of the protected header `header`."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        kid = json.loads(b64url_decode(header))["kid"]
        jwks = [key["publicJwk"] for key in self.fixture["verifierState"]["keys"] if key["kid"] == kid]
        self.assertEqual(len(jwks), 1, f"verifierState.keys does not hold exactly one key with kid {kid}")
        return Ed25519PublicKey.from_public_bytes(b64url_decode(jwks[0]["x"]))

    def test_both_verifiers_report_a_pass_with_the_reject_observed(self) -> None:
        category = self.fixture["expected"]["rejectCategory"]
        for verifier, command in COMMANDS.items():
            with self.subTest(verifier=verifier):
                run = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, timeout=300)
                self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", "replace")[-2000:])
                lines = entry(run.stdout.decode("utf-8"), self.name)
                self.assertEqual(len(lines), 3, f"no entry for fixtures/{self.name} in the report")
                self.assertEqual(lines[0], f"PASS  fixtures/{self.name}  [{self.fixture_type}]")
                self.assertEqual(lines[1], f"       expected: REJECT [{category}]")
                self.assertTrue(
                    lines[2].startswith(f"       observed: REJECT[{category}: "),
                    f"expected a reject with {category}, {lines[2].strip()}",
                )


class BadSignatureFixtureChecks(SingleDefectFixtureChecks):
    """The checks of one type's bad-signature fixture; a subclass names the type."""

    defect = "bad-signature"

    def test_only_the_signature_differs_from_the_valid_token(self) -> None:
        header, payload, signature = self.fixture["token"].split(".")
        valid_header, valid_payload, valid_signature = self.valid["token"].split(".")
        self.assertEqual((header, payload), (valid_header, valid_payload))
        self.assertNotEqual(signature, valid_signature)
        # Every other member is the valid fixture's, but for those that say what the fixture is.
        own = {"name", "description", "spec", "expected", "token"}
        self.assertEqual(
            {member: value for member, value in self.fixture.items() if member not in own},
            {member: value for member, value in self.valid.items() if member not in own},
        )

    def test_signature_does_not_verify_under_the_verifier_key(self) -> None:
        from cryptography.exceptions import InvalidSignature

        header, payload, signature = self.fixture["token"].split(".")
        key = self.verifier_key(header)
        signing_input = f"{header}.{payload}".encode("ascii")
        # The key is the one that verifies the valid token, which has the same signing input.
        key.verify(b64url_decode(self.valid["token"].split(".")[2]), signing_input)
        self.assertEqual(len(b64url_decode(signature)), 64, "the signature is not 64 bytes, the Ed25519 length")
        with self.assertRaises(InvalidSignature):
            key.verify(b64url_decode(signature), signing_input)

    def test_expected_is_that_of_the_cgt_bad_signature_fixture(self) -> None:
        self.assertEqual(self.fixture["expected"]["verifyResult"], "REJECT")
        self.assertEqual(self.fixture["expected"], load(CGT_BAD_SIGNATURE)["expected"])


class UnknownAlgFixtureChecks(SingleDefectFixtureChecks):
    """The checks of one type's unknown-alg fixture; a subclass names the type."""

    defect = "unknown-alg"

    def test_only_the_alg_differs_from_the_valid_token(self) -> None:
        header, payload, _ = self.fixture["token"].split(".")
        valid_header, valid_payload, _ = self.valid["token"].split(".")
        self.assertEqual(payload, valid_payload)
        cgt_alg = json.loads(b64url_decode(load(CGT_UNKNOWN_ALG)["token"].split(".")[0]))["alg"]
        # The valid header with its alg replaced, member order and spacing kept.
        valid_members = json.loads(b64url_decode(valid_header))
        self.assertNotEqual(valid_members["alg"], cgt_alg)
        want = json.dumps({**valid_members, "alg": cgt_alg}, separators=(",", ":"))
        self.assertEqual(b64url_decode(header).decode("utf-8"), want)
        # Every other member is the valid fixture's, but for those that say what the
        # fixture is and for the header's schema validity, which the alg decides.
        own = {"name", "description", "spec", "expected", "headerSchemaValid", "token"}
        self.assertEqual(
            {member: value for member, value in self.fixture.items() if member not in own},
            {member: value for member, value in self.valid.items() if member not in own},
        )

    def test_signature_verifies_under_the_verifier_key(self) -> None:
        # A real signature by the declared key over these bytes: a verifier that
        # does not look at alg finds nothing else to refuse.
        header, payload, signature = self.fixture["token"].split(".")
        self.verifier_key(header).verify(b64url_decode(signature), f"{header}.{payload}".encode("ascii"))

    def test_expected_is_that_of_the_cgt_unknown_alg_fixture(self) -> None:
        cgt = load(CGT_UNKNOWN_ALG)
        self.assertEqual(self.fixture["expected"]["verifyResult"], "REJECT")
        self.assertEqual(self.fixture["expected"], cgt["expected"])
        self.assertEqual(self.fixture["headerSchemaValid"], cgt["headerSchemaValid"])
        self.assertEqual(self.fixture["spec"], cgt["spec"])


class AitBadSignatureFixtureTest(BadSignatureFixtureChecks, unittest.TestCase):
    fixture_type = "ait"


class DaBadSignatureFixtureTest(BadSignatureFixtureChecks, unittest.TestCase):
    fixture_type = "da"


class BacBadSignatureFixtureTest(BadSignatureFixtureChecks, unittest.TestCase):
    fixture_type = "bac"


class AitUnknownAlgFixtureTest(UnknownAlgFixtureChecks, unittest.TestCase):
    fixture_type = "ait"


class DaUnknownAlgFixtureTest(UnknownAlgFixtureChecks, unittest.TestCase):
    fixture_type = "da"


class BacUnknownAlgFixtureTest(UnknownAlgFixtureChecks, unittest.TestCase):
    fixture_type = "bac"


if __name__ == "__main__":
    unittest.main()
