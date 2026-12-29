#!/usr/bin/env python3
"""Tests that each fixture's file name agrees with the form of its token.

README.md tells an implementer to feed a fixture's `token` (compact) or
`tokenGeneral` (JWS General JSON Serialization) to their verifier. Someone
whose verifier supports one form selects fixtures by the form part of the file
name, so these tests hold every file in fixtures/ to three rules:

  - a name with `-compact-` carries a `token` string and no `tokenGeneral`;
  - a name with `-general-` or `-hybrid-` carries a `tokenGeneral` object and
    no `token`;
  - every name has at least one of these form parts.

Every committed fixture follows the rules, so there is no list of exceptions.

The rules are one function of a name and a fixture, form_problems, so that they
are also run on in-memory copies of the committed fixtures whose token members
are swapped, removed, both present or of the wrong type, and on names without a
form part; each of these must be reported. scripts/test_fixture_names.py holds
the kind prefix and the `-valid` ending of the names.

fixtures/ is only read, and only the standard library is used.

Usage:
    python3 scripts/test_fixture_name_form.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"

# Each token member, and the type its value has once the JSON is parsed.
MEMBER_TYPES = {"token": str, "tokenGeneral": dict}
# The other token member: the one a fixture must not carry as well.
OTHER = {"token": "tokenGeneral", "tokenGeneral": "token"}
# Form part of a file name -> the token member a fixture so named carries.
FORM_PARTS = {"-compact-": "token", "-general-": "tokenGeneral", "-hybrid-": "tokenGeneral"}


def form_problems(name: str, fixture: dict) -> list[str]:
    """Each way file name `name` disagrees with the token members of `fixture`.

    Empty when the fixture follows the rules. A name with several form parts is
    held to the rule of each.
    """
    parts = [part for part in FORM_PARTS if part in name]
    if not parts:
        return [f"{name}: the name has none of the form parts {', '.join(FORM_PARTS)}"]
    problems: list[str] = []
    for part in parts:
        member = FORM_PARTS[part]
        wanted = MEMBER_TYPES[member]
        if member not in fixture:
            problems.append(f"{name}: the name has {part} but the fixture has no {member}")
        elif not isinstance(fixture[member], wanted):
            found = type(fixture[member]).__name__
            problems.append(f"{name}: the name has {part} but {member} is a {found}, not a {wanted.__name__}")
        if OTHER[member] in fixture:
            problems.append(f"{name}: the name has {part} but the fixture has a {OTHER[member]}")
    return problems


def committed() -> dict[str, dict]:
    """File name -> fixture, for every file in fixtures/.

    Not only the .json files, so that no other ending escapes the rules. Hidden
    files, which an operating system or editor leaves behind, are not fixtures.
    """
    return {
        path.name: json.loads(path.read_bytes().decode("utf-8"))
        for path in sorted(FIXTURES.iterdir())
        if not path.name.startswith(".")
    }


def without_token(fixture: dict) -> dict:
    """A copy of `fixture` with neither token member."""
    return {key: value for key, value in fixture.items() if key not in MEMBER_TYPES}


class FixtureNameFormTest(unittest.TestCase):
    def setUp(self) -> None:
        self.fixtures = committed()

    def test_every_committed_fixture_follows_the_rules(self) -> None:
        problems = [problem for name, fixture in self.fixtures.items() for problem in form_problems(name, fixture)]
        self.assertEqual(problems, [], "\n" + "\n".join(f"fixtures/{problem}" for problem in problems))

    def test_each_form_part_has_a_fixture(self) -> None:
        # No rule passes, here or below, for want of a file it applies to.
        for part in FORM_PARTS:
            with self.subTest(part=part):
                self.assertTrue([name for name in self.fixtures if part in name], f"no fixture's name has {part}")

    def test_swapped_token_members_are_reported(self) -> None:
        for name, fixture in self.fixtures.items():
            with self.subTest(file=name):
                swapped = {OTHER.get(key, key): value for key, value in fixture.items()}
                problems = "\n".join(form_problems(name, swapped))
                member = "token" if "-compact-" in name else "tokenGeneral"
                self.assertIn(f"the fixture has no {member}", problems)
                self.assertIn(f"the fixture has a {OTHER[member]}", problems)

    def test_removed_token_member_is_reported(self) -> None:
        for name, fixture in self.fixtures.items():
            with self.subTest(file=name):
                member = "token" if "-compact-" in name else "tokenGeneral"
                self.assertIn(f"the fixture has no {member}", "\n".join(form_problems(name, without_token(fixture))))

    def test_both_token_members_are_reported(self) -> None:
        # Present is enough: a null member is still one the name rules out.
        for name, fixture in self.fixtures.items():
            with self.subTest(file=name):
                member = "token" if "-compact-" in name else "tokenGeneral"
                both = {**fixture, OTHER[member]: None}
                self.assertIn(f"the fixture has a {OTHER[member]}", "\n".join(form_problems(name, both)))

    def test_token_member_of_the_wrong_type_is_reported(self) -> None:
        for name, fixture in self.fixtures.items():
            member = "token" if "-compact-" in name else "tokenGeneral"
            # The value the other member would have, and null.
            for value in (MEMBER_TYPES[OTHER[member]](), None):
                with self.subTest(file=name, value=value):
                    changed = {**fixture, member: value}
                    self.assertIn(f"but {member} is a ", "\n".join(form_problems(name, changed)))

    def test_name_without_a_form_part_is_reported(self) -> None:
        fixture = self.fixtures["cgt-compact-valid.json"]
        # No form, a form that is only part of a word, and one that ends the name.
        for name in ("cgt-valid.json", "cgt-compacted-valid.json", "cgt-valid-compact.json"):
            with self.subTest(file=name):
                problems = form_problems(name, fixture)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("none of the form parts", problems[0])

    def test_name_with_parts_of_both_forms_is_reported(self) -> None:
        # One token cannot be in both forms, whichever member holds it.
        for source in ("cgt-compact-valid.json", "cgt-general-valid.json"):
            with self.subTest(source=source):
                self.assertTrue(form_problems("cgt-general-compact-valid.json", self.fixtures[source]))


if __name__ == "__main__":
    unittest.main()
