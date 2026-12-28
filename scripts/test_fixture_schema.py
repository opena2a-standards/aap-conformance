#!/usr/bin/env python3
"""Tests that every fixture has the shape schemas/fixture.schema.json describes.

The schema is the machine-readable contract of a fixture file: the members it
must and may carry, their types, the two forms of `expected`, and that a token
is present. scripts/schema_validation.py checks something else, the decoded
token against the vendored AAP schemas. Three checks hold the schema here:

  - it is itself a valid schema of the draft it names, JSON Schema 2020-12;
  - every fixtures/*.json validates against it, unchanged;
  - it bites: a copy of a fixture with `expected` removed, with an unknown or
    misspelt top-level member, with no token, or with an `expected` in neither
    form fails validation, each for that reason.

Whether docs/using-the-fixtures.md and the schema say the same thing about a
member is not checked.

Usage:
    python3 scripts/test_fixture_schema.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.validators import validator_for

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA = REPO_ROOT / "schemas" / "fixture.schema.json"
FIXTURES = REPO_ROOT / "fixtures"


def load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def errors(validator: Draft202012Validator, fixture: object) -> list[str]:
    """Each way `fixture` fails the schema, as `<where>: <message>`, in a stable order."""
    found = sorted(validator.iter_errors(fixture), key=lambda error: list(map(str, error.absolute_path)))
    return [f"{'/'.join(map(str, error.absolute_path)) or '(top level)'}: {error.message}" for error in found]


class FixtureSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = load(SCHEMA)
        cls.validator = Draft202012Validator(cls.schema)
        cls.paths = sorted(FIXTURES.glob("*.json"))

    def fixture(self, name: str) -> dict:
        """A copy of fixtures/<name>.json that validates, for a test to break."""
        fixture = load(FIXTURES / f"{name}.json")
        self.assertEqual(errors(self.validator, fixture), [], f"fixtures/{name}.json must validate before it is changed")
        return copy.deepcopy(fixture)

    def assert_fails(self, fixture: dict, keyword: str, text: str) -> None:
        """`fixture` fails the schema with an error of `keyword` whose message holds `text`."""
        found = list(self.validator.iter_errors(fixture))
        self.assertTrue(found, "the changed fixture still validates")
        hits = [error for error in found if error.validator == keyword and text in error.message]
        self.assertTrue(hits, f"no {keyword} error naming {text!r}; got {errors(self.validator, fixture)}")

    def test_schema_is_a_valid_schema_of_the_draft_it_names(self) -> None:
        # Without "$schema", validator_for gives None rather than a default draft.
        self.assertIs(validator_for(self.schema, default=None), Draft202012Validator)
        Draft202012Validator.check_schema(self.schema)

    def test_every_fixture_validates(self) -> None:
        self.assertTrue(self.paths, f"no fixture under {FIXTURES}")
        for path in self.paths:
            with self.subTest(fixture=path.name):
                self.assertEqual(errors(self.validator, load(path)), [])

    def test_fixtures_cover_both_token_forms_and_both_verdicts(self) -> None:
        # Otherwise a branch of the schema could be wrong and no fixture show it.
        fixtures = [load(path) for path in self.paths]
        self.assertEqual({fixture["tokenForm"] for fixture in fixtures}, {"compact", "general"})
        self.assertEqual({fixture["expected"]["verifyResult"] for fixture in fixtures}, {"ACCEPT", "REJECT"})
        for member in ("delegation", "presentation", "presentations", "claimSchemaRef"):
            with self.subTest(member=member):
                self.assertTrue(any(member in fixture for fixture in fixtures), f"no fixture has `{member}`")
        self.assertTrue(any("requiredSuites" in fixture["verifierState"] for fixture in fixtures))

    def test_fixture_without_expected_fails(self) -> None:
        fixture = self.fixture("cgt-compact-valid")
        del fixture["expected"]
        self.assert_fails(fixture, "required", "'expected'")

    def test_fixture_with_an_unknown_top_level_member_fails(self) -> None:
        fixture = self.fixture("cgt-compact-valid")
        fixture["notes"] = "not a member of the format"
        self.assert_fails(fixture, "additionalProperties", "'notes'")

    def test_fixture_with_a_misspelt_optional_member_fails(self) -> None:
        # A misspelt required member also fails as missing; an optional one
        # fails only because the top level is closed.
        fixture = self.fixture("da-compact-valid")
        fixture["delegaton"] = fixture.pop("delegation")
        self.assert_fails(fixture, "additionalProperties", "'delegaton'")

    def test_fixture_with_no_token_fails(self) -> None:
        for name, member in (("cgt-compact-valid", "token"), ("cgt-general-valid", "tokenGeneral")):
            with self.subTest(fixture=name):
                fixture = self.fixture(name)
                del fixture[member]
                self.assert_fails(fixture, "anyOf", "")
                self.assert_fails(fixture, "required", f"'{member}'")

    def test_fixture_whose_token_is_not_in_the_member_token_form_names_fails(self) -> None:
        fixture = self.fixture("cgt-compact-valid")
        fixture["tokenForm"] = "general"
        self.assert_fails(fixture, "required", "'tokenGeneral'")

    def test_expected_in_neither_form_fails(self) -> None:
        accept = {"verifyResult": "ACCEPT"}
        reject = {"verifyResult": "REJECT", "rejectCategory": "EXPIRED", "reasonContains": "expired"}
        wrong = {
            "an ACCEPT with a reject category": {**accept, "rejectCategory": "EXPIRED"},
            "a REJECT with no category": {key: value for key, value in reject.items() if key != "rejectCategory"},
            "a REJECT with no reason text": {key: value for key, value in reject.items() if key != "reasonContains"},
            "a verdict that is neither": {"verifyResult": "MAYBE"},
            "a lowercase verdict": {"verifyResult": "accept"},
            "a misspelt member": {**reject, "reasonContain": "expired"},
            "no verdict": {},
            "a string": "ACCEPT",
        }
        for form in (accept, reject):
            fixture = self.fixture("cgt-compact-valid")
            fixture["expected"] = form
            self.assertEqual(errors(self.validator, fixture), [])
        for what, form in wrong.items():
            with self.subTest(expected=what):
                fixture = self.fixture("cgt-compact-valid")
                fixture["expected"] = form
                self.assert_fails(fixture, "oneOf", "")

    def test_clock_of_any_type_or_none_validates(self) -> None:
        # The clock is how a fixture pins CLOCK_INVALID, so the schema must not
        # refuse the forms docs/using-the-fixtures.md lists.
        for clock in (None, True, "1780315230", 1780315230.5, 2**53):
            with self.subTest(clock=clock):
                fixture = self.fixture("cgt-compact-valid")
                fixture["verifierState"]["clockNumericDate"] = clock
                self.assertEqual(errors(self.validator, fixture), [])
        fixture = self.fixture("cgt-compact-valid")
        del fixture["verifierState"]["clockNumericDate"]
        self.assertEqual(errors(self.validator, fixture), [])


if __name__ == "__main__":
    unittest.main()
