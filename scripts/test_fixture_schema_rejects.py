#!/usr/bin/env python3
"""Tests that schemas/fixture.schema.json refuses a fixture with a missing or wrong field.

One committed fixture, fixtures/cgt-compact-valid.json, validates as it stands.
Each sub-test then applies a single defect to an in-memory copy of it and
asserts that the copy fails validation, and at the place the defect was made, so
a refusal for some unrelated reason does not count:

  - `expected` removed;
  - `expected` set to a verdict that is neither ACCEPT nor REJECT, both as the
    `verifyResult` of the object the format uses and as a bare string;
  - `verifierState` removed;
  - neither `token` nor `tokenGeneral` present;
  - `verifierState.keys` set to a string instead of an array.

scripts/test_fixture_schema.py holds the schema to the committed fixtures, and
goes further into the forms of `expected`. Nothing is written to disk.

Usage:
    python3 scripts/test_fixture_schema_rejects.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Callable

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA = REPO_ROOT / "schemas" / "fixture.schema.json"
FIXTURE = REPO_ROOT / "fixtures" / "cgt-compact-valid.json"


def remove_expected(fixture: dict) -> None:
    del fixture["expected"]


def set_unknown_verdict(fixture: dict) -> None:
    fixture["expected"]["verifyResult"] = "MAYBE"


def set_expected_to_a_string(fixture: dict) -> None:
    fixture["expected"] = "MAYBE"


def remove_verifier_state(fixture: dict) -> None:
    del fixture["verifierState"]


def remove_both_tokens(fixture: dict) -> None:
    fixture.pop("token", None)
    fixture.pop("tokenGeneral", None)


def set_keys_to_a_string(fixture: dict) -> None:
    fixture["verifierState"]["keys"] = "broker-key-1"


# What is wrong, the change that makes it so, and the error the schema must
# give: the path it is at, its keyword, and text its message holds.
DEFECTS: tuple[tuple[str, Callable[[dict], None], str, str, str], ...] = (
    ("expected removed", remove_expected, "", "required", "'expected'"),
    ("expected.verifyResult is neither verdict", set_unknown_verdict, "expected", "oneOf", "'MAYBE'"),
    ("expected is a string that is neither verdict", set_expected_to_a_string, "expected", "oneOf", "'MAYBE'"),
    ("verifierState removed", remove_verifier_state, "", "required", "'verifierState'"),
    ("token and tokenGeneral both absent", remove_both_tokens, "", "anyOf", ""),
    ("verifierState.keys is a string", set_keys_to_a_string, "verifierState/keys", "type", "'broker-key-1'"),
)


class FixtureSchemaRejectsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
        self.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def errors(self, fixture: dict) -> list[tuple[str, str, str]]:
        """Each way `fixture` fails the schema, as (path, keyword, message)."""
        return [
            ("/".join(map(str, error.absolute_path)), error.validator, error.message)
            for error in self.validator.iter_errors(fixture)
        ]

    def test_each_single_defect_fails_validation(self) -> None:
        self.assertEqual(self.errors(self.fixture), [], f"{FIXTURE.name} must validate before it is changed")
        for defect, change, path, keyword, text in DEFECTS:
            with self.subTest(defect=defect):
                broken = copy.deepcopy(self.fixture)
                change(broken)
                found = self.errors(broken)
                self.assertTrue(found, f"the schema accepts a fixture with this defect: {defect}")
                hits = [error for error in found if error[:2] == (path, keyword) and text in error[2]]
                self.assertTrue(hits, f"no {keyword} error at {path or '(top level)'!r}; got {found}")


if __name__ == "__main__":
    unittest.main()
