#!/usr/bin/env python3
"""Tests that both reference verifiers judge a fixture by its data, not by how its file is written.

An implementer may copy the fixtures through a JSON formatter or check them out
with converted line endings. The files then hold the same JSON data in other
bytes, and every verdict must stay what it was. These tests write each file of
fixtures/ into a temporary folder in five other text forms:

  - compact: no insignificant whitespace at all;
  - indented: the same members in the same order, indented by a tab;
  - reversed: the members of every object, at every depth, in reverse order
    (tokenGeneral and the JWKs of verifierState.keys included); arrays keep
    their order, which is data;
  - crlf: the committed text with every line ending written CRLF;
  - no-final-newline: the committed text without its trailing newline.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are run over the committed fixtures and over each
form. For each verifier, every fixture's entry (the PASS or FAIL word, the
expected line and the observed line, reason included), the summary line and the
exit code must be the ones it gives for the committed files.

The clock fixtures depend on how a number is written, so every number literal
is kept: 1780315501.0 must not become 1780315501, nor -9007199254740992 lose a
digit. The crlf and no-final-newline forms do not re-serialize anything. For the
others, Python's json module reads an integer literal as an int, which has no
size limit that matters here and is written back digit for digit, and a literal
with a fraction as a float, which is written back with its fraction, a zero one
included. That is not taken on trust: a float can also be written back
differently (1e3 as 1000.0), so `same_data` reads every number of both texts as
its literal text and the tests compare those, for each fixture and each form.

The tokens are strings (or, in tokenGeneral, objects of strings), so no form
changes a signed byte.

The committed files are only read; MANIFEST.sha256 pins their bytes.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_fixture_file_formatting.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
# Each verifier: the interpreter and the script it is started with.
VERIFIERS = {
    "node": ("node", REPO_ROOT / "verifiers/node/verify.mjs"),
    "python": (sys.executable, REPO_ROOT / "verifiers/python/verify.py"),
}
ENTRY_RE = re.compile(r"(?:PASS|FAIL)  ")
STRING_RE = re.compile(r'"(?:[^"\\]|\\.)*"')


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


def same_data(one: str, other: str) -> bool:
    """Whether two JSON texts hold the same data, number literals included and member order aside."""
    return literal_data(one) == literal_data(other)


def member_orders(value: Any) -> list[list[str]]:
    """The member names, in order, of every object in `value`, by sorted path."""
    if isinstance(value, dict):
        return [list(value)] + [names for name in sorted(value) for names in member_orders(value[name])]
    if isinstance(value, list):
        return [names for item in value for names in member_orders(item)]
    return []


def reversed_members(value: Any) -> Any:
    """`value` with the members of every object in reverse order; arrays keep their order."""
    if isinstance(value, dict):
        return {name: reversed_members(value[name]) for name in reversed(value)}
    if isinstance(value, list):
        return [reversed_members(item) for item in value]
    return value


def compact(text: str) -> str:
    return json.dumps(json.loads(text), ensure_ascii=False, separators=(",", ":"))


def indented(text: str) -> str:
    return json.dumps(json.loads(text), ensure_ascii=False, indent="\t") + "\n"


def in_reverse(text: str) -> str:
    return json.dumps(reversed_members(json.loads(text)), ensure_ascii=False, indent=2) + "\n"


def crlf(text: str) -> str:
    return text.replace("\n", "\r\n")


def no_final_newline(text: str) -> str:
    return text.rstrip("\n")


FORMS = {
    "compact": compact,
    "indented": indented,
    "reversed": in_reverse,
    "crlf": crlf,
    "no-final-newline": no_final_newline,
}


class Report(NamedTuple):
    """What one run of a verifier says, with each file given by its name alone."""

    entries: dict[str, str]
    rest: list[str]  # the lines after the last entry: the summary
    exit_code: int
    output: str  # the end of what was printed, for messages


def read_report(folder: Path, stdout: str, stderr: str, exit_code: int) -> Report:
    """Splits a verifier's output over `folder` into one entry per fixture and the summary."""
    body, _, rest = stdout.rpartition("\n\n")
    entries: dict[str, str] = {}
    name = None
    for line in body.split("\n"):
        if ENTRY_RE.match(line):
            line = line.replace(f"{folder}/", "", 1)
            name = line.split("  ")[1]
            if name in entries:
                raise AssertionError(f"two entries for {name}")
            entries[name] = line
        elif name is not None:
            entries[name] += f"\n{line}"
    return Report(entries, rest.splitlines(), exit_code, f"{stdout[-2000:]}{stderr[-2000:]}")


def run(verifier: str, folder: Path) -> Report:
    interpreter, script = VERIFIERS[verifier]
    # Bytes, decoded here: text mode would turn a "\r\n" into "\n" and hide it.
    done = subprocess.run(
        [interpreter, str(script), str(folder)], cwd=script.parent, capture_output=True, timeout=300
    )
    stdout, stderr = (stream.decode("utf-8", "replace") for stream in (done.stdout, done.stderr))
    return read_report(folder, stdout, stderr, done.returncode)


class FixtureFileFormattingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-fixture-formatting-")
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        # Bytes, decoded here: text mode would hide how the lines end.
        cls.committed = {path.name: path.read_bytes().decode("utf-8") for path in sorted(FIXTURES.glob("*.json"))}
        cls.texts: dict[str, dict[str, str]] = {}
        cls.folders: dict[str, Path] = {}
        for form, rewrite in FORMS.items():
            cls.folders[form] = root / form
            cls.folders[form].mkdir()
            cls.texts[form] = {name: rewrite(text) for name, text in cls.committed.items()}
            for name, text in cls.texts[form].items():
                (cls.folders[form] / name).write_bytes(text.encode("utf-8"))
        cls.baseline = {verifier: run(verifier, FIXTURES) for verifier in VERIFIERS}

    def each_text(self) -> list[tuple[str, str, str, str]]:
        """Every (form, fixture name, committed text, re-formatted text)."""
        return [
            (form, name, self.committed[name], text)
            for form, texts in self.texts.items()
            for name, text in texts.items()
        ]

    def test_every_form_holds_the_same_data_in_other_bytes(self) -> None:
        self.assertTrue(self.committed, "fixtures/ holds no *.json file")
        for form, name, committed, text in self.each_text():
            with self.subTest(form=form, fixture=name):
                self.assertNotEqual(text, committed, "the form left the file as it was")
                self.assertTrue(same_data(committed, text), "the data or a number literal changed")

    def test_every_form_is_the_one_it_is_named_for(self) -> None:
        for form, name, committed, text in self.each_text():
            with self.subTest(form=form, fixture=name):
                orders, committed_orders = (member_orders(json.loads(t)) for t in (text, committed))
                if form == "reversed":
                    self.assertEqual(orders, [names[::-1] for names in committed_orders])
                else:
                    self.assertEqual(orders, committed_orders)
                if form == "compact":
                    self.assertIsNone(re.search(r"\s", STRING_RE.sub('""', text)), "whitespace outside a string")
                elif form == "indented":
                    self.assertTrue(all(line.startswith("\t") for line in text.splitlines()[1:-1]))
                elif form == "crlf":
                    self.assertIn("\r\n", text)
                    self.assertNotRegex(text, r"(?<!\r)\n")
                elif form == "no-final-newline":
                    self.assertTrue(text.endswith("}"))

    def test_the_reversed_form_reaches_the_token_and_the_keys(self) -> None:
        # The two places the reversal must reach, looked up by name, so that the
        # check does not rest on member_orders alone.
        reached = {"tokenGeneral": 0, "publicJwk": 0}
        for name, text in self.texts["reversed"].items():
            changed, committed = json.loads(text), json.loads(self.committed[name])
            pairs = [("tokenGeneral", changed.get("tokenGeneral"), committed.get("tokenGeneral"))]
            for new, old in zip(changed["verifierState"]["keys"], committed["verifierState"]["keys"], strict=True):
                pairs.append(("publicJwk", new.get("publicJwk"), old.get("publicJwk")))
            for place, new, old in pairs:
                if isinstance(old, dict) and len(old) > 1:
                    with self.subTest(fixture=name, place=place):
                        self.assertEqual(list(new), list(old)[::-1])
                    reached[place] += 1
        for place, count in reached.items():
            self.assertGreater(count, 0, f"no fixture has a {place} with two members or more")

    def test_the_committed_run_reports_every_fixture(self) -> None:
        # The control: two empty reports would be the same as each other.
        for verifier, report in self.baseline.items():
            with self.subTest(verifier=verifier):
                self.assertEqual(sorted(report.entries), sorted(self.committed), report.output)
                for name, entry in report.entries.items():
                    self.assertRegex(
                        entry,
                        r"\A(PASS|FAIL)  [^\n]+\n {7}expected: [^\n]+\n {7}observed: [^\n]+\Z",
                        f"the entry for {name} has not the three lines",
                    )
                self.assertEqual(len(report.rest), 1, report.output)
                self.assertRegex(report.rest[0], rf"\Asummary: .*\({len(self.committed)} fixtures\)\Z")

    def test_every_form_gets_the_committed_entries_summary_and_exit_code(self) -> None:
        for verifier, committed in self.baseline.items():
            for form, folder in self.folders.items():
                report = run(verifier, folder)
                for name in self.committed:
                    with self.subTest(verifier=verifier, form=form, fixture=name):
                        self.assertEqual(report.entries.get(name), committed.entries.get(name))
                with self.subTest(verifier=verifier, form=form):
                    self.assertEqual(sorted(report.entries), sorted(committed.entries), report.output)
                    self.assertEqual(report.rest, committed.rest, "the summary differs")
                    self.assertEqual(report.exit_code, committed.exit_code, report.output)


class SameDataTest(unittest.TestCase):
    """`same_data` tells number literals apart that a plain comparison takes for equal."""

    def test_layout_and_member_order_are_no_difference(self) -> None:
        self.assertTrue(same_data('{"a": 1, "b": [2.0, "x"]}\r\n', '{"b":[2.0,"x"],"a":1}'))

    def test_another_literal_for_the_same_number_is_a_difference(self) -> None:
        for one, other in (("2.0", "2"), ("1e3", "1000.0"), ("9007199254740993", "9007199254740992")):
            with self.subTest(one=one, other=other):
                self.assertFalse(same_data(f'{{"a":{one}}}', f'{{"a":{other}}}'))

    def test_array_order_is_a_difference(self) -> None:
        self.assertFalse(same_data("[1,2]", "[2,1]"))

    def test_a_repeated_member_name_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            same_data('{"a":1,"a":1}', '{"a":1}')


if __name__ == "__main__":
    unittest.main()
