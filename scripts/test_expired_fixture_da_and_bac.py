#!/usr/bin/env python3
"""Tests that the fixture set pins an expired DA and an expired BAC, as it pins an expired CGT.

fixtures/cgt-compact-expired.json is the valid compact CGT with the verifier
clock past the token's exp, and expects a reject. An implementer who runs only
the fixtures against a verifier of their own needs the same vector for the
other token kinds, or nothing in the set says an expired DA or an expired BAC
must be refused: fixtures/da-compact-outlives-delegator.json and
fixtures/bac-compact-ttl-exceeded.json bound the length of a token's validity
window at a clock inside it. For the kinds DA and BAC these tests check that
fixtures/<kind>-compact-expired.json

  - is the valid fixture of its kind, fixtures/<kind>-compact-valid.json, with
    the clock alone changed: the token, the keys, the schema flags and, on the
    DA, the `delegation` with the delegator's token are the valid fixture's,
    and what differs is verifierState.clockNumericDate and the members that
    say what the fixture is (name, description, spec, expected);
  - has a clock past the exp its token carries, by as many seconds as the
    clock of the CGT fixture is past the exp of the CGT;
  - carries the `expected` of the CGT fixture, and every spec reference of the
    CGT fixture that is not to the AAP spec (the RFC that defines exp), next
    to references to the AAP sections of its own kind;
  - is listed in MANIFEST.sha256, has a row in the docs/scope.md table, and is
    mapped in conformance.json with the level and the expected outcome the CGT
    fixture is mapped with;
  - is reported by each reference verifier, run over fixtures/ as the README
    says, as a PASS with a reject of that category observed.

One more test holds what the two fixtures are for: no other DA or BAC fixture
has a clock at or past its token's exp, so they are not duplicates, and the two
lifetime-bound fixtures named above are judged at a clock before exp.

fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_expired_fixture_da_and_bac.py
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
MANIFEST = REPO_ROOT / "MANIFEST.sha256"
PROFILE = REPO_ROOT / "conformance.json"
SCOPE = REPO_ROOT / "docs" / "scope.md"
CGT_EXPIRED = "cgt-compact-expired.json"
CGT_VALID = "cgt-compact-valid.json"
AAP = "AAP"
# The fixtures that bound the length of a validity window, by token kind.
LIFETIME_BOUND = {
    "da": "da-compact-outlives-delegator.json",
    "bac": "bac-compact-ttl-exceeded.json",
}
# The members that say what a fixture is, and so differ from the valid fixture's.
OWN_MEMBERS = {"name", "description", "spec", "expected"}
# The two commands of the README's first block, run from the repository root.
COMMANDS = {
    "node": ["node", "verifiers/node/verify.mjs", "fixtures"],
    "python": [sys.executable, "verifiers/python/verify.py", "fixtures"],
}

RUNS: dict[str, subprocess.CompletedProcess] = {}


def setUpModule() -> None:
    for verifier, command in COMMANDS.items():
        RUNS[verifier] = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, timeout=300)


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def token_exp(fixture: dict) -> int:
    """The exp of the compact token of `fixture`, read without verifying it."""
    payload = fixture["token"].split(".")[1]
    exp = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["exp"]
    if isinstance(exp, bool) or not isinstance(exp, int):
        raise ValueError(f"{fixture['name']}: exp is not an integer: {exp!r}")
    return exp


def clock(fixture: dict) -> int:
    """The verifier clock of `fixture`."""
    value = fixture["verifierState"]["clockNumericDate"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{fixture['name']}: the clock is not an integer: {value!r}")
    return value


def entry(stdout: str, name: str) -> list[str]:
    """The three lines of the report `stdout` that give the entry of fixtures/<name>, or fewer."""
    lines = stdout.splitlines()
    for index, line in enumerate(lines):
        if line.split("  ")[1:2] == [f"fixtures/{name}"]:
            return lines[index : index + 3]
    return []


def profile_entry(name: str) -> dict | None:
    """The requirement of conformance.json that is mapped to fixtures/<name>, or None."""
    found = [
        requirement
        for requirement in json.loads(PROFILE.read_text(encoding="utf-8"))["requirements"]
        if requirement["fixture"] == f"fixtures/{name}"
    ]
    return found[0] if len(found) == 1 else None


class ExpiredFixtureChecks:
    """The checks of one kind's expired fixture; a subclass names the kind and its AAP sections."""

    fixture_type: str
    # What the section of each AAP reference of the fixture starts with.
    aap_sections: tuple[str, ...]

    def setUp(self) -> None:
        self.name = f"{self.fixture_type}-compact-expired.json"
        self.assertTrue((FIXTURES / self.name).is_file(), f"fixtures/{self.name} does not exist")
        self.fixture = load(self.name)
        self.valid = load(f"{self.fixture_type}-compact-valid.json")
        self.cgt = load(CGT_EXPIRED)

    def test_only_the_clock_differs_from_the_valid_fixture(self) -> None:
        self.assertEqual(self.valid["expected"], {"verifyResult": "ACCEPT"})
        self.assertEqual(self.fixture["fixtureType"], self.fixture_type)
        self.assertEqual(self.fixture["token"], self.valid["token"])
        self.assertEqual(self.fixture.get("delegation"), self.valid.get("delegation"))
        self.assertEqual(list(self.fixture), list(self.valid), "the members are not the valid fixture's, in its order")

        def without_clock(fixture: dict) -> dict:
            members = {member: value for member, value in fixture.items() if member not in OWN_MEMBERS}
            state = dict(members["verifierState"])
            del state["clockNumericDate"]
            return {**members, "verifierState": state}

        self.assertEqual(without_clock(self.fixture), without_clock(self.valid))
        self.assertNotEqual(clock(self.fixture), clock(self.valid))
        self.assertEqual(self.fixture["name"], f"aap-v1/{self.name.removesuffix('.json')}")

    def test_the_clock_is_past_exp_as_far_as_the_cgt_fixtures_is(self) -> None:
        exp = token_exp(self.fixture)
        past = clock(self.cgt) - token_exp(self.cgt)
        self.assertGreater(past, 0, f"the clock of fixtures/{CGT_EXPIRED} is not past its token's exp")
        self.assertEqual(clock(self.fixture), exp + past)
        # The valid fixture is judged before that exp: the same token, accepted.
        self.assertLess(clock(self.valid), exp)

    def test_expected_is_that_of_the_cgt_expired_fixture(self) -> None:
        self.assertEqual(self.fixture["expected"]["verifyResult"], "REJECT")
        self.assertEqual(self.fixture["expected"], self.cgt["expected"])

    def test_spec_references_are_those_of_the_kind_and_the_exp_reference_of_the_cgt_fixture(self) -> None:
        spec = self.fixture["spec"]
        not_aap = [reference for reference in self.cgt["spec"] if reference["id"] != AAP]
        self.assertTrue(not_aap, f"fixtures/{CGT_EXPIRED} has no reference outside the AAP spec")
        self.assertEqual([reference for reference in spec if reference["id"] != AAP], not_aap)
        aap = [reference for reference in spec if reference["id"] == AAP]
        self.assertEqual(len(aap), len(self.aap_sections), [reference["section"] for reference in aap])
        for reference, section in zip(aap, self.aap_sections):
            with self.subTest(section=section):
                self.assertTrue(reference["section"].startswith(section), reference["section"])
                self.assertEqual(reference["ref"], self.cgt["spec"][0]["ref"])

    def test_the_manifest_the_scope_table_and_the_profile_name_it(self) -> None:
        path = f"fixtures/{self.name}"
        listed = [line.split("  ", 1)[1] for line in MANIFEST.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(listed.count(path), 1, f"MANIFEST.sha256 does not list {path} once")
        rows = [line for line in SCOPE.read_text(encoding="utf-8").splitlines() if f"`{path}`" in line]
        self.assertEqual(len(rows), 1, f"docs/scope.md does not have one row for {path}")
        self.assertIn("must-reject", rows[0])
        mapped, cgt_mapped = profile_entry(self.name), profile_entry(CGT_EXPIRED)
        self.assertIsNotNone(mapped, f"conformance.json does not map {path} once")
        self.assertIsNotNone(cgt_mapped, f"conformance.json does not map fixtures/{CGT_EXPIRED} once")
        self.assertEqual(mapped["fixtureType"], self.fixture_type)
        for member in ("level", "expected", "tokenForm"):
            with self.subTest(member=member):
                self.assertEqual(mapped[member], cgt_mapped[member])
        self.assertEqual(mapped["specRefs"], self.fixture["spec"])

    def test_both_verifiers_report_a_pass_with_the_reject_observed(self) -> None:
        category = self.cgt["expected"]["rejectCategory"]
        exp = token_exp(self.fixture)
        for verifier in COMMANDS:
            with self.subTest(verifier=verifier):
                run = RUNS[verifier]
                self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", "replace")[-2000:])
                lines = entry(run.stdout.decode("utf-8"), self.name)
                self.assertEqual(len(lines), 3, f"no entry for fixtures/{self.name} in the report")
                self.assertEqual(lines[0], f"PASS  fixtures/{self.name}  [{self.fixture_type}]")
                self.assertEqual(lines[1], f"       expected: REJECT [{category}]")
                self.assertTrue(
                    lines[2].startswith(f"       observed: REJECT[{category}: "),
                    f"expected a reject with {category}, {lines[2].strip()}",
                )
                # The exp the verifier found the clock past is the token's own.
                self.assertIn(f"exp {exp} ", lines[2])

    def test_no_other_fixture_of_the_kind_has_a_clock_at_or_past_exp(self) -> None:
        at_or_past = []
        for path in sorted(FIXTURES.glob(f"{self.fixture_type}-*.json")):
            fixture = json.loads(path.read_text(encoding="utf-8"))
            if "token" in fixture and clock(fixture) >= token_exp(fixture):
                at_or_past.append(path.name)
        self.assertEqual(at_or_past, [self.name])
        bound = load(LIFETIME_BOUND[self.fixture_type])
        self.assertLess(clock(bound), token_exp(bound))
        self.assertNotEqual(bound["expected"].get("rejectCategory"), self.cgt["expected"]["rejectCategory"])


class DaExpiredFixtureTest(ExpiredFixtureChecks, unittest.TestCase):
    fixture_type = "da"
    aap_sections = ("§5.3 ", "§4.2 ", "§9 ")

    def test_the_delegator_token_is_the_valid_cgt(self) -> None:
        self.assertEqual(self.fixture["delegation"], {"delegatorToken": load(CGT_VALID)["token"]})


class BacExpiredFixtureTest(ExpiredFixtureChecks, unittest.TestCase):
    fixture_type = "bac"
    aap_sections = ("§6.4 ", "§6.1 ", "§9 ")

    def test_the_validity_window_is_within_the_cap_the_ttl_fixture_exceeds(self) -> None:
        def window(fixture: dict) -> int:
            payload = fixture["token"].split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            return claims["exp"] - claims["iat"]

        self.assertLess(window(self.fixture), window(load(LIFETIME_BOUND["bac"])))
        self.assertEqual(window(self.fixture), window(self.valid))


if __name__ == "__main__":
    unittest.main()
