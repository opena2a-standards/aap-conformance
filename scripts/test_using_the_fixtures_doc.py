#!/usr/bin/env python3
"""Tests that docs/using-the-fixtures.md names every field the fixtures carry.

The page tells an implementer what each member of a fixture is for, so a member
it leaves out is one the implementer has to guess at, and a verifierState member
it names that no fixture has is one they look for in vain. Two checks hold the
page to fixtures/*.json:

  - every top-level member of any fixture is a code-formatted name in the page
    (`token`), and every member of any fixture's verifierState is one under its
    full name (`verifierState.keys`);
  - every code-formatted name in the page that begins with `verifierState.`
    names a member that at least one fixture's verifierState has.

Whether the page describes a member correctly is not checked.

Usage:
    python3 scripts/test_using_the_fixtures_doc.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DOC = REPO_ROOT / "docs" / "using-the-fixtures.md"
FIXTURES = REPO_ROOT / "fixtures"
# A Markdown code span: text between two backtick runs of the same length.
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.DOTALL)
STATE = "verifierState"
STATE_PREFIX = f"{STATE}."


def code_names(page: str) -> set[str]:
    """The text of each code span in Markdown text `page`."""
    return {match.group(2).strip() for match in CODE_SPAN.finditer(page)}


def fixture_fields() -> dict[str, str]:
    """Each member name the fixtures carry -> the first fixture file that has it.

    A top-level member is under its own name, a member of verifierState under
    `verifierState.<name>`.
    """
    fields: dict[str, str] = {}
    for path in sorted(FIXTURES.glob("*.json")):
        fixture = json.loads(path.read_text(encoding="utf-8"))
        names = list(fixture)
        state = fixture.get(STATE)
        if isinstance(state, dict):
            names += [STATE_PREFIX + name for name in state]
        for name in names:
            fields.setdefault(name, f"fixtures/{path.name}")
    return fields


class UsingTheFixturesDocTest(unittest.TestCase):
    def setUp(self) -> None:
        self.names = code_names(DOC.read_text(encoding="utf-8"))
        self.fields = fixture_fields()
        self.state_fields = {name: path for name, path in self.fields.items() if name.startswith(STATE_PREFIX)}
        self.assertTrue(self.state_fields, f"no fixture under {FIXTURES} has a {STATE} member")

    def test_page_names_every_field_the_fixtures_carry(self) -> None:
        for name, path in self.fields.items():
            with self.subTest(field=name):
                if name not in self.names:
                    self.fail(f"docs/using-the-fixtures.md does not name `{name}`, which {path} has")

    def test_page_names_no_verifier_state_field_the_fixtures_lack(self) -> None:
        # No fixture has a stale name, so the message points at one that shows
        # a member verifierState does have.
        known, example = next(iter(self.state_fields.items()))
        for name in sorted(self.names):
            if not name.startswith(STATE_PREFIX):
                continue
            with self.subTest(field=name):
                if name not in self.state_fields:
                    self.fail(
                        f"docs/using-the-fixtures.md names `{name}`, which no fixture has; "
                        f"the fixtures have {sorted(self.state_fields)} ({example} has `{known}`)"
                    )


if __name__ == "__main__":
    unittest.main()
