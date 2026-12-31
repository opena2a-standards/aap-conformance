#!/usr/bin/env python3
"""Tests that both reference verifiers give every fixture the same entry once members they do not read are added to its file.

An implementer may annotate the fixtures they vendor, and a later version of
the suite may add a member to the format. A reference verifier that stopped on
a member it does not read, or whose verdict such a member changed, would make
the set fragile. scripts/test_fixture_file_formatting.py holds the verdicts
steady when a file is written in other bytes with the same data; these tests
hold them steady when a file carries more data than the verifiers read.

Every file of fixtures/ is written into a temporary folder once for each
variant, with one member added and nothing else changed:

  - top-level-string: a top-level member whose value is a string;
  - top-level-object: a top-level member whose value is an object, with a
    member of every JSON type in it;
  - top-level-array: a top-level member whose value is an array, with an item
    of every JSON type in it;
  - verifier-state-member: a member inside verifierState, next to the keys and
    the clock.

The added names begin with `xUnread`. Neither verifier's source holds them and
schemas/fixture.schema.json does not define them, which
test_added_names_are_unread_and_undefined checks rather than takes on trust.

The member is added to the committed text, not to parsed data, so that no
number literal is rewritten: the clock fixtures depend on how a number is
written (1780315501.0 is not 1780315501 to them).
test_every_copy_is_its_fixture_with_the_one_member_added reads each copy back
and compares it to its fixture, number literals included.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are run over fixtures/ and over the folder of each
variant: 2 x 5 processes, started once for the whole class. An entry is what a
verifier prints for one file: its PASS or FAIL word, the bracketed fixture type
after the path, its expected line and its observed line. The path itself is
left out, as it differs between folders. For each variant the tests check that:

  - each verifier prints for every changed copy the entry it prints for the
    unchanged fixture;
  - the summary counts and the exit code are those of the run over fixtures/;
  - the Node entry and the Python entry of every changed copy are the same.

test_the_unchanged_run_reports_every_fixture is the control: the entries the
others compare against are whole, one for every file of fixtures/.

The verifiers are not required to refuse or to report an unread member; the
schema (scripts/test_fixture_schema.py) is what holds the committed files to
the members the format defines.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_fixture_unread_members.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
SCHEMA = REPO_ROOT / "schemas" / "fixture.schema.json"
SOURCES = {
    "node": REPO_ROOT / "verifiers" / "node" / "verify.mjs",
    "python": REPO_ROOT / "verifiers" / "python" / "verify.py",
}
COMMANDS = {
    "node": ["node", str(SOURCES["node"])],
    "python": [sys.executable, str(SOURCES["python"])],
}
WORKERS = min(8, os.cpu_count() or 1)

# The run every other run is compared against: fixtures/ itself.
UNCHANGED = "unchanged"


class Variant(NamedTuple):
    """One member to add to every fixture file."""

    inside: str | None  # the top-level member whose object gets the new member; None for the top level
    member: str
    value: Any
    what: str  # for messages


VARIANTS = {
    "top-level-string": Variant(
        None,
        "xUnreadNote",
        "Vendored by an implementer; no verifier reads this member.",
        "a top-level member with a string value",
    ),
    "top-level-object": Variant(
        None,
        "xUnreadRecord",
        {
            "reviewer": "implementer",
            "ticket": 4127,
            "ratio": 0.5,
            "open": False,
            "closed": None,
            "labels": ["vendored", "annotated"],
            "origin": {"suite": "a later version", "depth": 2},
        },
        "a top-level member with an object value",
    ),
    "top-level-array": Variant(
        None,
        "xUnreadList",
        ["first", 2, 2.5, True, None, {"in": "an array"}, []],
        "a top-level member with an array value",
    ),
    "verifier-state-member": Variant(
        "verifierState",
        "xUnreadSetting",
        "strict",
        "a member inside verifierState",
    ),
}

HEAD_RE = re.compile(r"^(PASS|FAIL)  (.+\.json)  (.*)$")
SUMMARY_RE = re.compile(r"^summary: (\d+) pass, (\d+) fail \((\d+) fixtures\)$")
EXPECTED_PREFIX = "       expected: "
OBSERVED_PREFIX = "       observed: "
# How a fixture file ends: the closing brace of its object, on its own line.
TOP_LEVEL_END = "\n}\n"


class Number(NamedTuple):
    """A JSON number, as the text it is written with."""

    literal: str


def unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """The members of an object; a repeated name, which a dict would drop, is an error."""
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError(f"an object repeats a member name: {[name for name, _ in pairs]}")
    return members


def literal_data(text: str) -> Any:
    """The data of JSON `text`, with every number kept as its literal."""
    return json.loads(text, parse_int=Number, parse_float=Number, object_pairs_hook=unique_members)


def member_text(variant: Variant) -> str:
    """The added member as JSON text: its name, a colon and its value."""
    return f"{json.dumps(variant.member)}: {json.dumps(variant.value)}"


def with_member(text: str, variant: Variant) -> str:
    """The fixture file `text` with the member of `variant` added and no other byte changed.

    The text is taken to be laid out as scripts/generate-fixtures.mjs writes
    it: indented by two spaces, with a final newline. A top-level member is
    added after the last one; a member inside an object is added before its
    first one.
    """
    if variant.inside is None:
        if not text.endswith(TOP_LEVEL_END):
            raise ValueError("the file does not end with the closing brace of its object and a newline")
        return f"{text[: -len(TOP_LEVEL_END)]},\n  {member_text(variant)}{TOP_LEVEL_END}"
    opening = f'\n  "{variant.inside}": {{\n'
    if text.count(opening) != 1:
        raise ValueError(f"the file has not one top-level {variant.inside} object with a member in it")
    return text.replace(opening, f"{opening}    {member_text(variant)},\n", 1)


class Entry(NamedTuple):
    """What a verifier prints for one file, without the file's path."""

    word: str  # PASS or FAIL
    kind: str  # what follows the path on the first line: the bracketed fixture type
    details: tuple[str, ...]  # the expected line and the observed line


def entries(stdout: str) -> list[tuple[str, Entry]]:
    """The (file name, entry) of each entry in a verifier's output, in the order printed.

    A PASS or FAIL line that names no .json file is kept under the whole line,
    so that it is seen as an entry no fixture accounts for.
    """
    found: list[tuple[str, list[str]]] = []
    open_entry = False
    for line in stdout.splitlines():
        head = HEAD_RE.match(line)
        if head:
            found.append((Path(head[2]).name, [head[1], head[3]]))
            open_entry = True
        elif line.startswith(("PASS", "FAIL")):
            found.append((line, [line[:4], ""]))
            open_entry = True
        elif open_entry and line.startswith((EXPECTED_PREFIX, OBSERVED_PREFIX)):
            found[-1][1].append(line)
        else:
            open_entry = False
    return [(name, Entry(parts[0], parts[1], tuple(parts[2:]))) for name, parts in found]


def summary_counts(run: subprocess.CompletedProcess[str]) -> list[tuple[int, int, int]]:
    """The (pass, fail, total) counts of each summary line a verifier printed."""
    found = (SUMMARY_RE.match(line) for line in run.stdout.splitlines())
    return [(int(counts[1]), int(counts[2]), int(counts[3])) for counts in found if counts]


def run_verifier(verifier: str, folder: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*COMMANDS[verifier], str(folder)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-3000:]}\nstderr:\n{run.stderr[-2000:]}"


class FixtureUnreadMembersTest(unittest.TestCase):
    committed: dict[str, str]
    names: list[str]
    copies: dict[str, dict[str, str]]
    folders: dict[str, Path]
    runs: dict[tuple[str, str], subprocess.CompletedProcess[str]]

    @classmethod
    def setUpClass(cls) -> None:
        # Bytes, decoded and encoded here: text mode could rewrite a line ending.
        cls.committed = {path.name: path.read_bytes().decode("utf-8") for path in sorted(FIXTURES.glob("*.json"))}
        cls.names = sorted(cls.committed)

        tmp = tempfile.TemporaryDirectory(prefix="aap-fixture-unread-members-")
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()

        cls.copies = {}
        cls.folders = {UNCHANGED: FIXTURES}
        for label, variant in VARIANTS.items():
            cls.folders[label] = root / label
            cls.folders[label].mkdir()
            cls.copies[label] = {}
            for name, text in cls.committed.items():
                try:
                    cls.copies[label][name] = with_member(text, variant)
                except ValueError as exc:
                    raise AssertionError(f"fixtures/{name}, variant {label}: {exc}") from exc
                (cls.folders[label] / name).write_bytes(cls.copies[label][name].encode("utf-8"))

        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            pending = {
                (verifier, label): pool.submit(run_verifier, verifier, folder)
                for label, folder in cls.folders.items()
                for verifier in COMMANDS
            }
        cls.runs = {key: future.result() for key, future in pending.items()}

    def setUp(self) -> None:
        self.assertNotEqual(self.names, [], f"{FIXTURES} holds no *.json file, so nothing would be verified")
        self.assertEqual(len(self.runs), len(COMMANDS) * (len(VARIANTS) + 1))

    def unchanged_entries(self, verifier: str) -> dict[str, Entry]:
        """Each fixture's entry in `verifier`'s run over fixtures/, by file name."""
        run = self.runs[verifier, UNCHANGED]
        printed = entries(run.stdout)
        self.assertEqual(
            sorted(name for name, _ in printed),
            self.names,
            f"{verifier} did not print one entry for every file of fixtures/\n{report(run)}",
        )
        return dict(printed)

    def check_variant(self, label: str) -> None:
        """Holds both verifiers to the unchanged entries, summary counts and exit code for one variant."""
        variant = VARIANTS[label]
        printed: dict[str, dict[str, Entry]] = {}
        for verifier in COMMANDS:
            unchanged = self.unchanged_entries(verifier)
            run = self.runs[verifier, label]
            found = entries(run.stdout)
            printed[verifier] = dict(found)
            for name in self.names:
                with self.subTest(fixture=name, variant=label, verifier=verifier):
                    self.assertEqual(
                        printed[verifier].get(name),
                        unchanged[name],
                        f"the {verifier} verifier gives fixtures/{name} another entry once its file has "
                        f"{variant.what} ({variant.member}), variant {label}\n{report(run)}",
                    )
            with self.subTest(variant=label, verifier=verifier, check="files with an entry"):
                self.assertEqual(sorted(name for name, _ in found), self.names, report(run))
            with self.subTest(variant=label, verifier=verifier, check="summary counts and exit code"):
                was = self.runs[verifier, UNCHANGED]
                self.assertEqual(
                    summary_counts(run),
                    summary_counts(was),
                    f"the {verifier} verifier counts the fixtures of variant {label} otherwise\n{report(run)}",
                )
                self.assertEqual(
                    run.returncode,
                    was.returncode,
                    f"the {verifier} verifier exits otherwise for variant {label}\n{report(run)}",
                )
        for name in self.names:
            with self.subTest(fixture=name, variant=label, verifiers="node and python"):
                self.assertIsNotNone(printed["node"].get(name), f"node printed no entry for {name}, variant {label}")
                self.assertEqual(
                    printed["node"].get(name),
                    printed["python"].get(name),
                    f"the node and the python verifier give fixtures/{name} different entries once its file has "
                    f"{variant.what} ({variant.member}), variant {label}",
                )

    def test_added_names_are_unread_and_undefined(self) -> None:
        texts = {f"the {verifier} verifier": path.read_text(encoding="utf-8") for verifier, path in SOURCES.items()}
        texts["the fixture schema"] = SCHEMA.read_text(encoding="utf-8")
        members = [variant.member for variant in VARIANTS.values()]
        self.assertEqual(len(set(members)), len(members), "two variants add the same name")
        for where, text in texts.items():
            # The control: a name that is read is found, so an absent one is absent.
            self.assertIn("verifierState", text, f"{where} does not name verifierState: is it the file meant?")
            for label, variant in VARIANTS.items():
                with self.subTest(variant=label, where=where):
                    self.assertNotIn(variant.member, text, f"{where} holds {variant.member}")
                    self.assertNotIn("xUnread", text)
        for label, variant in VARIANTS.items():
            with self.subTest(variant=label):
                self.assertTrue(variant.member.startswith("xUnread"), variant.member)
        # The variants the task names: a string, an object and an array at the
        # top level, and a member inside verifierState.
        top_level = [type(variant.value) for variant in VARIANTS.values() if variant.inside is None]
        self.assertEqual(sorted(kind.__name__ for kind in top_level), ["dict", "list", "str"])
        self.assertEqual([variant.inside for variant in VARIANTS.values() if variant.inside], ["verifierState"])

    def test_every_copy_is_its_fixture_with_the_one_member_added(self) -> None:
        for label, variant in VARIANTS.items():
            added = member_text(variant)
            for name in self.names:
                with self.subTest(fixture=name, variant=label):
                    committed, copy = self.committed[name], self.copies[label][name]
                    self.assertNotIn(variant.member, committed, "the fixture has the name already")
                    written = f",\n  {added}" if variant.inside is None else f"    {added},\n"
                    self.assertEqual(copy.count(written), 1)
                    self.assertEqual(copy.replace(written, ""), committed, "a byte outside the added member changed")
                    data = literal_data(copy)
                    place = data if variant.inside is None else data[variant.inside]
                    self.assertIsInstance(place, dict)
                    self.assertEqual(place.pop(variant.member), literal_data(json.dumps(variant.value)))
                    self.assertEqual(data, literal_data(committed), "more than the one member differs")
            self.assertEqual(
                {path.name: path.read_bytes() for path in self.folders[label].iterdir()},
                {name: text.encode("utf-8") for name, text in self.copies[label].items()},
                f"the folder of variant {label} does not hold one changed copy of every fixture",
            )
            self.assertNotIn(REPO_ROOT, self.folders[label].parents, "a changed copy was written into the tree")
        # The verifiers have run by now: fixtures/ is as it was read before them.
        self.assertEqual(
            {path.name: path.read_bytes().decode("utf-8") for path in sorted(FIXTURES.glob("*.json"))},
            self.committed,
            "fixtures/ changed while the tests ran",
        )

    def test_the_unchanged_run_reports_every_fixture(self) -> None:
        # The control: two empty or half-printed reports would be the same as each other.
        total = len(self.names)
        for verifier in COMMANDS:
            run = self.runs[verifier, UNCHANGED]
            unchanged = self.unchanged_entries(verifier)
            for name in self.names:
                with self.subTest(fixture=name, verifier=verifier):
                    entry = unchanged[name]
                    self.assertIn(entry.word, ("PASS", "FAIL"))
                    self.assertRegex(entry.kind, r"^\[[^\[\]]+\]$", report(run))
                    self.assertEqual(len(entry.details), 2, entry)
                    self.assertTrue(entry.details[0].startswith(EXPECTED_PREFIX), entry)
                    self.assertTrue(entry.details[1].startswith(OBSERVED_PREFIX), entry)
            with self.subTest(verifier=verifier, check="summary counts"):
                counts = summary_counts(run)
                self.assertEqual(len(counts), 1, report(run))
                self.assertEqual(counts[0][2], total, report(run))
                self.assertEqual(counts[0][0] + counts[0][1], total, report(run))
                self.assertEqual(counts[0][0], sum(entry.word == "PASS" for entry in unchanged.values()), report(run))
        for name in self.names:
            with self.subTest(fixture=name, variant=UNCHANGED, verifiers="node and python"):
                self.assertEqual(
                    self.unchanged_entries("node")[name],
                    self.unchanged_entries("python")[name],
                    f"the node and the python verifier give the unchanged fixtures/{name} different entries",
                )

    def test_top_level_string_member(self) -> None:
        self.check_variant("top-level-string")

    def test_top_level_object_member(self) -> None:
        self.check_variant("top-level-object")

    def test_top_level_array_member(self) -> None:
        self.check_variant("top-level-array")

    def test_verifier_state_member(self) -> None:
        self.check_variant("verifier-state-member")

    def test_every_variant_has_its_test(self) -> None:
        tested = {
            "top-level-string": self.test_top_level_string_member,
            "top-level-object": self.test_top_level_object_member,
            "top-level-array": self.test_top_level_array_member,
            "verifier-state-member": self.test_verifier_state_member,
        }
        self.assertEqual(sorted(tested), sorted(VARIANTS))


class WithMemberTest(unittest.TestCase):
    """`with_member` adds the member where it says and keeps every other byte."""

    TEXT = '{\n  "name": "n",\n  "verifierState": {\n    "clockNumericDate": 5.0,\n    "keys": []\n  },\n  "token": "t"\n}\n'

    def test_a_top_level_member_goes_after_the_last_one(self) -> None:
        self.assertEqual(
            with_member(self.TEXT, Variant(None, "added", [1, "two"], "")),
            self.TEXT.replace('"token": "t"\n', '"token": "t",\n  "added": [1, "two"]\n'),
        )

    def test_a_member_inside_an_object_goes_before_its_first_one(self) -> None:
        self.assertEqual(
            with_member(self.TEXT, Variant("verifierState", "added", "v", "")),
            self.TEXT.replace('    "clockNumericDate"', '    "added": "v",\n    "clockNumericDate"'),
        )

    def test_another_layout_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            with_member(self.TEXT.rstrip("\n"), Variant(None, "added", "v", ""))
        with self.assertRaises(ValueError):
            with_member('{\n  "verifierState": {},\n  "token": "t"\n}\n', Variant("verifierState", "added", "v", ""))

    def test_a_number_literal_is_told_from_another_for_the_same_number(self) -> None:
        self.assertNotEqual(literal_data('{"a": 5.0}'), literal_data('{"a": 5}'))
        with self.assertRaises(ValueError):
            literal_data('{"a": 1, "a": 1}')


if __name__ == "__main__":
    unittest.main()
