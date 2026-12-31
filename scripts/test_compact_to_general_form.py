#!/usr/bin/env python3
"""Tests that both reference verifiers reject every compact must-reject fixture once it is carried in JWS General JSON form.

The must-reject fixtures exercise most defects (aap_crit, cnf, jti, trust
class, the verifier clock, delegation, an unknown alg) in compact form only. In
JWS General JSON form (AAP-SPEC §9.4) the set holds a bad signature, a missing
signature and an expired token. A verifier whose general-form path left out a
check its compact path applies would accept, in a `tokenGeneral` container, a
token it rejects as a compact string. These tests carry the compact fixtures
over to the general form and hold both verifiers to a reject.

For every file in fixtures/ that carries `token`, a string that splits on "."
into exactly three segments, a copy is written into a temporary folder under
the fixture's file name. In the copy

  - `token` is replaced by a `tokenGeneral` container that holds the same three
    segments: the second as `payload`, and one entry in `signatures` with the
    first as `protected` and the third as `signature`, the members the
    committed general fixtures (fixtures/cgt-general-valid.json) give theirs;
  - `tokenForm`, the member that records the form, is "general", as it is in
    the committed general fixtures;
  - every other member is as committed: the verifier state, the optional inputs
    (`delegation`, `presentation`, `presentations`) and `expected`.

The change is made to the committed text, not to parsed data, so that no number
literal is rewritten: the clock fixtures depend on how a number is written
(1780315501.0 is not 1780315501 to them).
test_every_copy_is_its_fixture_carried_in_general_form reads each copy back and
compares it to its fixture, number literals included. A fixture whose token has
not three segments (fixtures/cgt-compact-two-segments.json) has no payload and
signature to carry over and is left out, as are the fixtures that carry
`tokenGeneral` already.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are each run once over the folder. An entry is
what a verifier prints for one file: its PASS or FAIL word, the bracketed
fixture type after the path, its expected line and its observed line. The tests
check that:

  - both verifiers observe a reject, and never ACCEPT, for the copy of every
    must-reject fixture (test_must_reject_copies_are_rejected_by_both_verifiers);
  - the Node entry and the Python entry of every copy are the same
    (test_node_and_python_print_the_same_entry_for_every_copy);
  - both verifiers observe VALID_COPY_CATEGORY for the copy of every valid
    fixture (test_valid_copies_are_rejected_for_the_typ_header_parameter);
  - the set is not empty of either kind and each verifier prints one entry,
    with an observed verdict, for every copy (test_the_run_is_not_vacuous).

A verifier is judged by the verdict it observes, not by its exit code or its
PASS or FAIL word: `expected` is carried over unchanged, and the reject
category it pins for the compact token need not be the one the general form
meets first.

What the committed verifiers observe, and what these tests do not show: a
general-form protected header is exactly {alg, kid} (§9.4), and a compact
header carries `typ` as well. The header is signed, so it cannot be rewritten,
and it is judged before the signature and the claim set. The copy of a valid
fixture is therefore rejected, UNKNOWN_HEADER_PARAM for `typ`, and so is the
copy of every must-reject fixture whose own defect is judged later than the
header parameters. Only a defect judged earlier (the verifier clock, a segment
that is not base64url, a duplicated header member) is met in the copy. The
tests hold that a compact token put into the general container is never
accepted; they do not show that the general-form path applies the claim-set
checks (aap_crit, cnf, jti, trust class, delegation) to it, which needs a token
signed over a general-form header.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, and when there is no fixture to copy.

Usage:
    python3 scripts/test_compact_to_general_form.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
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
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
WORKERS = min(2, os.cpu_count() or 1)

# What `tokenForm` holds in the committed general fixtures, and the members of
# their `tokenGeneral` container and of each entry of its `signatures`.
# test_the_container_is_shaped_as_the_committed_general_fixtures_shape_theirs
# holds these to fixtures/, rather than takes them on trust.
GENERAL_FORM = "general"
CONTAINER_MEMBERS = ["payload", "signatures"]
ENTRY_MEMBERS = ["protected", "signature"]

# The verdict both committed verifiers observe today for the copy of a valid
# fixture: REJECT, category UNKNOWN_HEADER_PARAM, for the `typ` parameter of
# signatures[0]. A compact protected header is {alg, typ, kid}; a general-form
# one is exactly {alg, kid} (AAP-SPEC §9.4), so the header a compact token was
# signed over holds a parameter the general form does not admit.
VALID_COPY_CATEGORY = "UNKNOWN_HEADER_PARAM"
VALID_COPY_REASON_PARTS = ("signatures[0]", '"typ"')

HEAD_RE = re.compile(r"^(PASS|FAIL)  (.+\.json)  (.*)$")
SUMMARY_RE = re.compile(r"^summary: (\d+) pass, (\d+) fail \((\d+) fixtures\)$")
REJECT_RE = re.compile(r"^REJECT\[([A-Z_]+): (.*)\]$")
EXPECTED_PREFIX = "       expected: "
OBSERVED_PREFIX = "       observed: "
# How a fixture file writes its compact token: the last member of its object,
# a string on one line, before the closing brace on its own line.
TOKEN_MEMBER_RE = re.compile(r'\n  "token": ("(?:[^"\\\n]|\\.)*")\n}\n\Z')
FORM_MEMBER_RE = re.compile(r'(\n  "tokenForm": )("(?:[^"\\\n]|\\.)*")')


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


def compact_segments(fixture: Any) -> list[str] | None:
    """The three segments of the compact token `fixture` carries, or None when it carries none of three."""
    token = fixture.get("token") if isinstance(fixture, dict) else None
    if not isinstance(token, str):
        return None
    segments = token.split(".")
    return segments if len(segments) == 3 else None


def general_container(segments: list[str]) -> dict[str, Any]:
    """The JWS General JSON container that holds the three segments of a compact token."""
    protected, payload, signature = segments
    return {"payload": payload, "signatures": [{"protected": protected, "signature": signature}]}


def in_general_form(text: str) -> str:
    """The fixture file `text` with its compact token carried in a `tokenGeneral` container.

    The text is taken to be laid out as scripts/generate-fixtures.mjs writes
    it: indented by two spaces, `token` its last member, with a final newline.
    `tokenForm`, when the file has it, is set to "general". No other byte
    changes.
    """
    segments = compact_segments(json.loads(text))
    if segments is None:
        raise ValueError("the file carries no token of three segments")
    member = TOKEN_MEMBER_RE.search(text)
    if member is None or json.loads(member[1]).split(".") != segments:
        raise ValueError("the file does not end with its token member and the closing brace of its object")
    container = json.dumps(general_container(segments), indent=2).replace("\n", "\n  ")
    text = f'{text[: member.start()]}\n  "tokenGeneral": {container}\n}}\n'
    text, count = FORM_MEMBER_RE.subn(lambda form: form[1] + json.dumps(GENERAL_FORM), text)
    if count > 1:
        raise ValueError("the file has more than one top-level tokenForm member")
    return text


class Entry(NamedTuple):
    """What a verifier prints for one file, without the file's path."""

    word: str  # PASS or FAIL
    kind: str  # what follows the path on the first line: the bracketed fixture type
    details: tuple[str, ...]  # the expected line and the observed line


def entries(stdout: str) -> list[tuple[str, Entry]]:
    """The (file name, entry) of each entry in a verifier's output, in the order printed.

    A PASS or FAIL line that names no .json file is kept under the whole line,
    so that it is seen as an entry no copy accounts for.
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


def observed_verdict(entry: Entry) -> str | None:
    """The verdict of the observed line of `entry`, or None when it has not exactly one."""
    observed = [line[len(OBSERVED_PREFIX):] for line in entry.details if line.startswith(OBSERVED_PREFIX)]
    return observed[0] if len(observed) == 1 else None


def header_members(segment: str) -> list[str]:
    """The member names of the protected header `segment` encodes, in the order written."""
    text = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)).decode("utf-8")
    return [name for name, _ in json.loads(text, object_pairs_hook=list)]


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


class CompactToGeneralFormTest(unittest.TestCase):
    committed: dict[str, str]
    data: dict[str, Any]
    copies: dict[str, str]
    must_reject: list[str]
    valid: list[str]
    folder: Path
    runs: dict[str, subprocess.CompletedProcess[str]]
    printed: dict[str, list[tuple[str, Entry]]]

    @classmethod
    def setUpClass(cls) -> None:
        # Bytes, decoded and encoded here: text mode could rewrite a line ending.
        cls.committed = {path.name: path.read_bytes().decode("utf-8") for path in sorted(FIXTURES.glob("*.json"))}
        cls.data = {name: json.loads(text) for name, text in cls.committed.items()}

        tmp = tempfile.TemporaryDirectory(prefix="aap-compact-to-general-form-")
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name).resolve()

        cls.copies = {}
        for name, text in cls.committed.items():
            if compact_segments(cls.data[name]) is None:
                continue
            try:
                cls.copies[name] = in_general_form(text)
            except ValueError as exc:
                raise AssertionError(f"fixtures/{name}: {exc}") from exc
            (cls.folder / name).write_bytes(cls.copies[name].encode("utf-8"))

        def verdict(name: str) -> Any:
            expected = cls.data[name].get("expected")
            return expected.get("verifyResult") if isinstance(expected, dict) else None

        cls.must_reject = [name for name in cls.copies if verdict(name) == "REJECT"]
        cls.valid = [name for name in cls.copies if verdict(name) == "ACCEPT"]

        cls.runs = {}
        cls.printed = {}
        if cls.copies:
            with ThreadPoolExecutor(max_workers=WORKERS) as pool:
                pending = {verifier: pool.submit(run_verifier, verifier, cls.folder) for verifier in COMMANDS}
            cls.runs = {verifier: future.result() for verifier, future in pending.items()}
            cls.printed = {verifier: entries(run.stdout) for verifier, run in cls.runs.items()}

    def setUp(self) -> None:
        # Every test is over the copies: with none of a kind, it would hold nothing.
        self.assertNotEqual(self.must_reject, [], f"{FIXTURES} holds no must-reject fixture with a compact token")
        self.assertNotEqual(self.valid, [], f"{FIXTURES} holds no valid fixture with a compact token")
        self.assertEqual(sorted(self.runs), sorted(COMMANDS))

    def entry_of(self, verifier: str, name: str) -> Entry:
        """The one entry `verifier` prints for the copy `name`, which must observe a verdict."""
        run = self.runs[verifier]
        found = [entry for printed_name, entry in self.printed[verifier] if printed_name == name]
        self.assertEqual(
            len(found), 1, f"the {verifier} verifier prints {len(found)} entries for the copy of {name}\n{report(run)}"
        )
        verdict = observed_verdict(found[0])
        self.assertIsNotNone(
            verdict, f"the {verifier} verifier observes no verdict for the copy of {name}: {found[0]}\n{report(run)}"
        )
        self.assertTrue(
            verdict == "ACCEPT" or REJECT_RE.match(verdict),
            f"the {verifier} verifier observes neither ACCEPT nor a reject for the copy of {name}: {verdict!r}",
        )
        return found[0]

    def test_the_run_is_not_vacuous(self) -> None:
        self.assertGreaterEqual(len(self.must_reject), 1)
        self.assertGreaterEqual(len(self.valid), 1)
        # A copy is of one kind or the other: none is left out of both lists.
        self.assertEqual(sorted(self.must_reject + self.valid), sorted(self.copies))
        for verifier in COMMANDS:
            run = self.runs[verifier]
            with self.subTest(verifier=verifier, check="files with an entry"):
                self.assertEqual(
                    sorted(name for name, _ in self.printed[verifier]),
                    sorted(self.copies),
                    f"the {verifier} verifier does not print one entry for every copy\n{report(run)}",
                )
            with self.subTest(verifier=verifier, check="summary count"):
                counts = [SUMMARY_RE.match(line) for line in run.stdout.splitlines()]
                self.assertEqual([int(count[3]) for count in counts if count], [len(self.copies)], report(run))
            for name in self.copies:
                with self.subTest(verifier=verifier, fixture=name):
                    entry = self.entry_of(verifier, name)
                    self.assertIn(entry.word, ("PASS", "FAIL"))
                    self.assertEqual(entry.kind, f"[{self.data[name]['fixtureType']}]")
                    self.assertEqual(len(entry.details), 2, entry)
                    self.assertTrue(entry.details[0].startswith(EXPECTED_PREFIX), entry)

    def test_every_copy_is_its_fixture_carried_in_general_form(self) -> None:
        for name, fixture in self.data.items():
            with self.subTest(fixture=name):
                segments = compact_segments(fixture)
                if segments is None:
                    # Left out: in general form already, or with no three segments to carry over.
                    self.assertNotIn(name, self.copies)
                    self.assertTrue(
                        "tokenGeneral" in fixture or "token" in fixture,
                        f"fixtures/{name} carries neither token nor tokenGeneral",
                    )
                    continue
                self.assertNotIn("tokenGeneral", fixture, "the fixture carries both forms")
                committed, copy = literal_data(self.committed[name]), literal_data(self.copies[name])
                self.assertNotIn("token", copy)
                container = copy.pop("tokenGeneral")
                self.assertEqual(container, general_container(segments))
                entry = container["signatures"][0]
                self.assertEqual(
                    f"{entry['protected']}.{container['payload']}.{entry['signature']}",
                    committed.pop("token"),
                    "the container does not hold the three segments of the token",
                )
                # The form a copy records is the one that sends a verifier down its general-form path.
                self.assertIn("tokenForm", committed, f"fixtures/{name} does not record its form")
                self.assertNotEqual(committed["tokenForm"], GENERAL_FORM)
                self.assertEqual(copy.pop("tokenForm"), GENERAL_FORM)
                del committed["tokenForm"]
                self.assertEqual(copy, committed, "a member other than the token and its form differs")
                for member in ("verifierState", "expected"):
                    self.assertIn(member, copy)
        self.assertEqual(
            {path.name: path.read_bytes() for path in self.folder.iterdir()},
            {name: text.encode("utf-8") for name, text in self.copies.items()},
            "the temporary folder does not hold one copy of every fixture with a compact token",
        )
        self.assertNotIn(REPO_ROOT, self.folder.parents, "a copy was written into the tree")
        # The verifiers have run by now: fixtures/ is as it was read before them.
        self.assertEqual(
            {path.name: path.read_bytes().decode("utf-8") for path in sorted(FIXTURES.glob("*.json"))},
            self.committed,
            "fixtures/ changed while the tests ran",
        )

    def test_the_container_is_shaped_as_the_committed_general_fixtures_shape_theirs(self) -> None:
        general = {name: fixture for name, fixture in self.data.items() if "tokenGeneral" in fixture}
        self.assertIn("cgt-general-valid.json", general)
        shaped = {**general, **{name: json.loads(text) for name, text in self.copies.items()}}
        self.assertEqual(len(shaped), len(general) + len(self.copies), "a copy is named as a general fixture is")
        for name, fixture in shaped.items():
            with self.subTest(fixture=name, copy=name in self.copies):
                self.assertNotIn("token", fixture)
                self.assertEqual(fixture.get("tokenForm"), GENERAL_FORM)
                container = fixture["tokenGeneral"]
                self.assertEqual(list(container), CONTAINER_MEMBERS)
                self.assertIsInstance(container["payload"], str)
                self.assertIsInstance(container["signatures"], list)
                self.assertGreaterEqual(len(container["signatures"]), 1)
                for entry in container["signatures"]:
                    self.assertEqual(list(entry), ENTRY_MEMBERS)
                    self.assertTrue(all(isinstance(value, str) for value in entry.values()), entry)
        # The text too: a copy ends with its container written as a committed general fixture writes its own.
        texts = {**{name: self.committed[name] for name in general}, **self.copies}
        for name, text in texts.items():
            with self.subTest(fixture=name, copy=name in self.copies, check="layout"):
                written = json.dumps(shaped[name]["tokenGeneral"], indent=2).replace("\n", "\n  ")
                self.assertTrue(text.endswith(f'\n  "tokenGeneral": {written}\n}}\n'), text[-400:])
        for name in self.copies:
            with self.subTest(fixture=name, check="one entry"):
                self.assertEqual(len(shaped[name]["tokenGeneral"]["signatures"]), 1)

    def test_must_reject_copies_are_rejected_by_both_verifiers(self) -> None:
        for name in self.must_reject:
            for verifier in COMMANDS:
                with self.subTest(fixture=name, verifier=verifier):
                    verdict = observed_verdict(self.entry_of(verifier, name))
                    self.assertNotEqual(
                        verdict,
                        "ACCEPT",
                        f"the {verifier} verifier accepts the must-reject fixtures/{name} once its token is "
                        f"carried in JWS General JSON form\n{report(self.runs[verifier])}",
                    )
                    self.assertRegex(verdict, REJECT_RE)

    def test_node_and_python_print_the_same_entry_for_every_copy(self) -> None:
        for name in self.copies:
            with self.subTest(fixture=name):
                self.assertEqual(
                    self.entry_of("node", name),
                    self.entry_of("python", name),
                    f"the node and the python verifier give fixtures/{name} different entries once its token "
                    f"is carried in JWS General JSON form",
                )

    def test_valid_copies_are_rejected_for_the_typ_header_parameter(self) -> None:
        # Pinned: what the committed verifiers observe today, the same in both.
        # REJECT[UNKNOWN_HEADER_PARAM], for `typ` in signatures[0] (see VALID_COPY_CATEGORY).
        for name in self.valid:
            verdicts = {verifier: observed_verdict(self.entry_of(verifier, name)) for verifier in COMMANDS}
            with self.subTest(fixture=name, check="both verifiers"):
                self.assertEqual(verdicts["node"], verdicts["python"])
            for verifier, verdict in verdicts.items():
                with self.subTest(fixture=name, verifier=verifier):
                    reject = REJECT_RE.match(verdict)
                    self.assertIsNotNone(reject, f"the {verifier} verifier observes {verdict!r} for the copy of {name}")
                    self.assertEqual(reject[1], VALID_COPY_CATEGORY, verdict)
                    for part in VALID_COPY_REASON_PARTS:
                        self.assertIn(part, reject[2])
            with self.subTest(fixture=name, check="the header that is rejected"):
                # Why the verdict is what it is: the signed header holds `typ`.
                protected = json.loads(self.copies[name])["tokenGeneral"]["signatures"][0]["protected"]
                self.assertEqual(header_members(protected), ["alg", "typ", "kid"])
        # And no committed general fixture that is accepted has it in a header.
        accepted = [
            fixture
            for fixture in self.data.values()
            if "tokenGeneral" in fixture and fixture["expected"]["verifyResult"] == "ACCEPT"
        ]
        self.assertNotEqual(accepted, [])
        for fixture in accepted:
            for entry in fixture["tokenGeneral"]["signatures"]:
                with self.subTest(fixture=fixture["name"]):
                    self.assertEqual(header_members(entry["protected"]), ["alg", "kid"])


class InGeneralFormTest(unittest.TestCase):
    """`in_general_form` moves the three segments into the container and keeps every other byte."""

    TEXT = (
        '{\n  "name": "n",\n  "tokenForm": "compact",\n  "verifierState": {\n    "clockNumericDate": 5.0\n  },\n'
        '  "delegation": {\n    "delegatorToken": "d.e.f"\n  },\n  "token": "aGVhZA.cGF5.c2ln"\n}\n'
    )
    GENERAL = (
        '{\n  "name": "n",\n  "tokenForm": "general",\n  "verifierState": {\n    "clockNumericDate": 5.0\n  },\n'
        '  "delegation": {\n    "delegatorToken": "d.e.f"\n  },\n  "tokenGeneral": {\n    "payload": "cGF5",\n'
        '    "signatures": [\n      {\n        "protected": "aGVhZA",\n        "signature": "c2ln"\n      }\n'
        "    ]\n  }\n}\n"
    )

    def test_the_segments_go_into_the_container_and_the_form_is_general(self) -> None:
        self.assertEqual(in_general_form(self.TEXT), self.GENERAL)

    def test_a_file_without_the_form_member_gets_none(self) -> None:
        without = self.TEXT.replace('  "tokenForm": "compact",\n', "")
        self.assertEqual(in_general_form(without), self.GENERAL.replace('  "tokenForm": "general",\n', ""))

    def test_an_empty_segment_is_carried_as_the_empty_string(self) -> None:
        self.assertEqual(compact_segments({"token": "a..c"}), ["a", "", "c"])
        self.assertEqual(
            general_container(["a", "", "c"]),
            {"payload": "", "signatures": [{"protected": "a", "signature": "c"}]},
        )

    def test_a_token_of_other_than_three_segments_is_not_carried(self) -> None:
        for token in ("a.b", "a.b.c.d", "", None, 3, ["a", "b", "c"]):
            with self.subTest(token=token):
                self.assertIsNone(compact_segments({"token": token}))
        self.assertIsNone(compact_segments({"tokenGeneral": {}}))
        with self.assertRaises(ValueError):
            in_general_form(self.TEXT.replace("aGVhZA.cGF5.c2ln", "aGVhZA.cGF5"))

    def test_another_layout_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            in_general_form(self.TEXT.rstrip("\n"))
        with self.assertRaises(ValueError):
            in_general_form('{\n  "token": "a.b.c",\n  "name": "n"\n}\n')

    def test_a_number_literal_is_told_from_another_for_the_same_number(self) -> None:
        self.assertNotEqual(literal_data('{"a": 5.0}'), literal_data('{"a": 5}'))
        with self.assertRaises(ValueError):
            literal_data('{"a": 1, "a": 1}')

    def test_the_observed_verdict_is_read_from_the_entry(self) -> None:
        printed = entries(
            "PASS  /tmp/x/a.json  [cgt]\n       expected: REJECT [EXPIRED]\n"
            "       observed: REJECT[EXPIRED: token expired (exp 1 <= clock 2)]\n"
            "FAIL  /tmp/x/b.json  [cgt]\n       expected: REJECT [EXPIRED]\n       observed: ACCEPT\n"
            "FAIL  /tmp/x/c.json  (load error: bad)\n\nsummary: 1 pass, 2 fail (3 fixtures)\n"
        )
        self.assertEqual([name for name, _ in printed], ["a.json", "b.json", "c.json"])
        verdicts = [observed_verdict(entry) for _, entry in printed]
        self.assertEqual(verdicts[1:], ["ACCEPT", None])
        self.assertEqual(REJECT_RE.match(verdicts[0])[1], "EXPIRED")
        self.assertIsNone(REJECT_RE.match("ACCEPT"))


if __name__ == "__main__":
    unittest.main()
