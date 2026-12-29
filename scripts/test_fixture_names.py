#!/usr/bin/env python3
"""Tests that each fixture's file name agrees with its content.

Implementers select fixtures by name: every `*-valid.json` as fixtures that
must be accepted, every `da-*.json` for a DA verifier. The fixture JSON Schema
checks what a file holds but cannot see what the file is called, so these
tests hold every .json file in fixtures/ to two rules:

  1. the part of the file name before the first hyphen is one of the token
     kinds (ait, cgt, da, bac) and equals the file's `fixtureType`, the kind
     the verifiers print in brackets after the path;
  2. a file whose name ends in `-valid.json` expects ACCEPT
     (`expected.verifyResult`).

Rule 2 runs one way only: a fixture that expects ACCEPT may have another
ending. A file that is not a JSON object cannot be held to either rule and is
reported as unreadable.

The rules are one function over a folder, name_problems, so that they are also
run on a temporary folder of copies, where they must report

  - a valid fixture saved under another kind's prefix, or under a prefix that
    is no kind (rule 1);
  - a must-reject fixture saved under a name ending in `-valid.json` (rule 2);
  - nothing for copies saved under their own names.

docs/using-the-fixtures.md tells a reader they can rely on the two rules; one
test checks that a paragraph of the page still states them, in the terms the
rules use here.

Every file the tests write is in a temporary folder that is removed when the
test ends; fixtures/ is only read. Only the standard library is used.

Usage:
    python3 scripts/test_fixture_names.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
DOC = REPO_ROOT / "docs" / "using-the-fixtures.md"

# The token kinds: what a fixture's `fixtureType` can be.
KINDS = ("ait", "cgt", "da", "bac")
# The ending of the name of a fixture that must be accepted.
VALID_SUFFIX = "-valid.json"
ACCEPT = "ACCEPT"
REJECT = "REJECT"

KIND_RULE = "kind prefix"
VALID_RULE = "-valid means ACCEPT"
UNREADABLE = "unreadable"

# A Markdown code span: text between two backtick runs of the same length.
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.DOTALL)


class Problem(NamedTuple):
    """One file name that disagrees with what the file holds."""

    file: str
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"{self.file}: {self.rule}: {self.detail}"


def name_kind(name: str) -> str:
    """The first hyphen-separated part of file name `name`."""
    return name.split("-", 1)[0]


def name_problems(folder: Path) -> list[Problem]:
    """Each way the name of a .json file in `folder` disagrees with its content.

    Empty when every file follows both rules. A file can be reported once for
    each rule it breaks.
    """
    problems: list[Problem] = []
    for path in sorted(folder.glob("*.json")):
        name = path.name
        try:
            fixture = json.loads(path.read_bytes().decode("utf-8"))
        except ValueError as exc:
            problems.append(Problem(name, UNREADABLE, f"not JSON in UTF-8: {exc}"))
            continue
        if not isinstance(fixture, dict):
            problems.append(Problem(name, UNREADABLE, "not a JSON object"))
            continue

        prefix = name_kind(name)
        declared = fixture.get("fixtureType")
        if prefix not in KINDS:
            problems.append(
                Problem(name, KIND_RULE, f"the name begins with {prefix!r}, which is not one of the token kinds {KINDS}")
            )
        elif declared != prefix:
            problems.append(
                Problem(name, KIND_RULE, f"the name begins with {prefix!r} but fixtureType is {declared!r}")
            )

        if name.endswith(VALID_SUFFIX):
            expected = fixture.get("expected")
            result = expected.get("verifyResult") if isinstance(expected, dict) else None
            if result != ACCEPT:
                problems.append(
                    Problem(name, VALID_RULE, f"the name ends in {VALID_SUFFIX} but expected.verifyResult is {result!r}")
                )
    return problems


def committed() -> dict[str, dict]:
    """File name -> fixture, for every .json file in fixtures/."""
    return {
        path.name: json.loads(path.read_bytes().decode("utf-8"))
        for path in sorted(FIXTURES.glob("*.json"))
    }


def paragraphs(page: str) -> list[str]:
    """The blocks of Markdown text `page` that blank lines separate."""
    return [block.strip() for block in re.split(r"\n(?:[ \t]*\n)+", page) if block.strip()]


def code_spans(text: str) -> set[str]:
    """The text of each code span in Markdown `text`."""
    return {match.group(2).strip() for match in CODE_SPAN.finditer(text)}


class CommittedFixtureNamesTest(unittest.TestCase):
    def test_every_committed_fixture_follows_both_rules(self) -> None:
        self.assertTrue(list(FIXTURES.glob("*.json")), f"no .json file in {FIXTURES}")
        problems = name_problems(FIXTURES)
        self.assertEqual(problems, [], "\n" + "\n".join(f"fixtures/{problem}" for problem in problems))

    def test_both_rules_have_files_to_hold(self) -> None:
        # Neither rule passes for want of a file it applies to: every kind has
        # a fixture named for it, and some names end in -valid.json.
        names = list(committed())
        for kind in KINDS:
            with self.subTest(kind=kind):
                self.assertTrue(
                    [name for name in names if name_kind(name) == kind], f"no fixture's name begins with {kind}-"
                )
        self.assertTrue(
            [name for name in names if name.endswith(VALID_SUFFIX)], f"no fixture's name ends in {VALID_SUFFIX}"
        )


class RulesBiteTest(unittest.TestCase):
    """The rules, run on copies of committed fixtures in a temporary folder."""

    def setUp(self) -> None:
        self.fixtures = committed()
        self.before = sorted(path.name for path in FIXTURES.iterdir())
        tmp = tempfile.TemporaryDirectory(prefix="aap-fixture-names-")
        self.folder = Path(tmp.name)
        # Registered first, so it runs after the folder is removed.
        self.addCleanup(self.check_nothing_left_behind)
        self.addCleanup(tmp.cleanup)

    def check_nothing_left_behind(self) -> None:
        self.assertFalse(self.folder.exists(), f"the temporary folder {self.folder} was not removed")
        self.assertEqual(sorted(path.name for path in FIXTURES.iterdir()), self.before, "fixtures/ was changed")

    def save_copy(self, source: str, name: str) -> None:
        """Save the bytes of committed fixture `source` as `name` in the temporary folder."""
        shutil.copyfile(FIXTURES / source, self.folder / name)

    def valid_fixture(self, kind: str) -> str:
        """The name of a committed fixture of `kind` whose name ends in -valid.json."""
        for name, fixture in self.fixtures.items():
            if fixture["fixtureType"] == kind and name.endswith(VALID_SUFFIX):
                return name
        self.fail(f"no committed {kind} fixture's name ends in {VALID_SUFFIX}")

    def reject_fixture(self, kind: str) -> str:
        """The name of a committed fixture of `kind` that expects REJECT."""
        for name, fixture in self.fixtures.items():
            if fixture["fixtureType"] == kind and fixture["expected"]["verifyResult"] == REJECT:
                return name
        self.fail(f"no committed {kind} fixture expects {REJECT}")

    def test_copies_under_their_own_names_are_not_reported(self) -> None:
        # The control: a copy is reported for its name, not for being a copy.
        for kind in KINDS:
            for source in (self.valid_fixture(kind), self.reject_fixture(kind)):
                self.save_copy(source, source)
        self.assertEqual(len(list(self.folder.iterdir())), 2 * len(KINDS))
        self.assertEqual(name_problems(self.folder), [])

    def test_valid_fixture_under_another_kinds_prefix_is_reported(self) -> None:
        saved = []
        for kind in KINDS:
            source = self.valid_fixture(kind)
            for other in KINDS:
                if other == kind:
                    continue
                # ait-compact-valid.json -> cgt-from-ait-compact-valid.json
                name = f"{other}-from-{source}"
                self.save_copy(source, name)
                saved.append((name, other, kind))
        problems = name_problems(self.folder)
        self.assertEqual([(problem.file, problem.rule) for problem in problems], [(name, KIND_RULE) for name, _, _ in sorted(saved)])
        for problem, (name, other, kind) in zip(problems, sorted(saved)):
            with self.subTest(file=name):
                self.assertIn(repr(other), problem.detail)
                self.assertIn(repr(kind), problem.detail)

    def test_valid_fixture_under_a_prefix_that_is_no_kind_is_reported(self) -> None:
        source = self.valid_fixture("cgt")
        # No hyphen, another word, another case, and a kind that is only the start of the first part.
        names = ["valid.json", f"jwt-{source}", f"CGT-{source}", f"cgtx-{source}", f"-{source}"]
        for name in names:
            self.save_copy(source, name)
        problems = name_problems(self.folder)
        self.assertEqual([(problem.file, problem.rule) for problem in problems], [(name, KIND_RULE) for name in sorted(names)])

    def test_reject_fixture_named_valid_is_reported(self) -> None:
        saved = []
        for kind in KINDS:
            source = self.reject_fixture(kind)
            # ait-compact-bad-signature.json -> ait-compact-bad-signature-valid.json
            name = source[: -len(".json")] + VALID_SUFFIX
            self.assertNotIn(name, self.fixtures)
            self.save_copy(source, name)
            saved.append(name)
        problems = name_problems(self.folder)
        self.assertEqual([(problem.file, problem.rule) for problem in problems], [(name, VALID_RULE) for name in sorted(saved)])
        for problem in problems:
            with self.subTest(file=problem.file):
                self.assertIn(repr(REJECT), problem.detail)

    def test_a_copy_that_breaks_both_rules_is_reported_for_each(self) -> None:
        source = self.reject_fixture("da")
        name = "bac-" + source[: -len(".json")] + VALID_SUFFIX
        self.save_copy(source, name)
        self.assertEqual(
            [(problem.file, problem.rule) for problem in name_problems(self.folder)],
            [(name, KIND_RULE), (name, VALID_RULE)],
        )

    def test_valid_name_without_an_accept_verdict_is_reported(self) -> None:
        # Rule 2 asks for ACCEPT; a missing or malformed `expected` is not one.
        fixture = self.fixtures[self.valid_fixture("cgt")]
        for label, expected in (("absent", None), ("string", ACCEPT), ("lowercase", {"verifyResult": "accept"})):
            changed = {key: value for key, value in fixture.items() if key != "expected"}
            if expected is not None:
                changed["expected"] = expected
            (self.folder / f"cgt-{label}{VALID_SUFFIX}").write_text(json.dumps(changed), encoding="utf-8")
        self.assertEqual(
            [(problem.file, problem.rule) for problem in name_problems(self.folder)],
            [(f"cgt-{label}{VALID_SUFFIX}", VALID_RULE) for label in ("absent", "lowercase", "string")],
        )

    def test_file_that_is_not_a_json_object_is_reported(self) -> None:
        (self.folder / "cgt-compact-valid.json").write_bytes(b'{"fixtureType": "cgt"')
        (self.folder / "da-compact-valid.json").write_bytes(b'["da"]')
        (self.folder / "notes.txt").write_bytes(b"not a fixture")
        self.assertEqual(
            [(problem.file, problem.rule) for problem in name_problems(self.folder)],
            [("cgt-compact-valid.json", UNREADABLE), ("da-compact-valid.json", UNREADABLE)],
        )


class PageStatesTheRulesTest(unittest.TestCase):
    def test_one_paragraph_states_both_rules(self) -> None:
        # The paragraph names, as code, what the rules here compare: each kind
        # and `fixtureType` for rule 1, the ending and the verdict for rule 2.
        wanted = {*KINDS, "fixtureType", VALID_SUFFIX, ACCEPT}
        closest: set[str] = wanted
        for paragraph in paragraphs(DOC.read_text(encoding="utf-8")):
            missing = wanted - code_spans(paragraph)
            if not missing:
                return
            if len(missing) < len(closest):
                closest = missing
        self.fail(
            "no paragraph of docs/using-the-fixtures.md states both file name rules: "
            f"the closest one lacks the code spans {sorted(closest)}"
        )

    def test_paragraphs_and_code_spans_are_read_from_markdown(self) -> None:
        page = "One `a` and\n`b c`.\n\n  \nTwo ``d`e``.\n"
        self.assertEqual(paragraphs(page), ["One `a` and\n`b c`.", "Two ``d`e``."])
        self.assertEqual([code_spans(block) for block in paragraphs(page)], [{"a", "b c"}, {"d`e"}])


if __name__ == "__main__":
    unittest.main()
