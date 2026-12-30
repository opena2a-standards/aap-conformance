#!/usr/bin/env python3
"""Tests that both reference verifiers reject a valid general or hybrid fixture once its JWS container is wrongly shaped.

A token in JWS General JSON form is an object, `tokenGeneral`, with a `payload`
string and a `signatures` array whose entries are objects with a `protected` and
a `signature` string (AAP-SPEC §9.4). A verifier that indexes into that
container without checking its shape throws on one that is shaped otherwise, and
a thrown error is not a verdict. scripts/test_general_signatures_array.py
changes the array as a whole: it empties it, removes it, and replaces it by
null, by a string (the empty one and an entry's signature) and by an object (the
empty one and the entries under the keys "0", "1" and so on). These tests take
the shapes it leaves. For each file in fixtures/ that expects ACCEPT and carries
a `tokenGeneral` they write copies in which

  - `signatures` is not an array (test_signatures_wrong_type):
      - signatures-number: the number of entries the array had;
      - signatures-string-json: a string, the JSON text of the array;
      - signatures-object-entry: an object, the first entry itself and not an
        array that holds it.
    Null is not among them: the other file asserts it, and there is one null.
    Its string and its object are other values than these two, which are what a
    verifier that parses a string, or that takes a lone entry for an array of
    one, would accept;
  - one entry of `signatures` is wrongly shaped, for each entry N in turn while
    the others stay as they are (test_entry_wrong_shape):
      - entry-N-null: the entry is null;
      - entry-N-string: the entry is a string, its protected header, the payload
        and its signature joined by dots as a compact serialization has them;
      - entry-N-no-protected, entry-N-no-signature: the entry lacks that member;
      - entry-N-protected-number, entry-N-signature-number: that member is the
        number 1;
  - `payload` is not a string (test_payload_wrong_shape):
      - payload-removed: `payload` is not a member of `tokenGeneral`;
      - payload-number: `payload` is the number 1;

run each verifier over the copies, and check that it observes a reject for every
one, that it prints no stack trace or uncaught exception, and that the two
verifiers observe the same. The reject category is the one
fixtures/cgt-compact-two-segments.json pins for a malformed token.

`expected` in a copy is a reject with that category, and nothing else in it
changes. An unchanged copy of each fixture goes through the same run and must be
accepted, so a reject comes from the shape alone, and each verifier must exit 0.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, and when there is no fixture to change.

Usage:
    python3 scripts/test_general_container_shape.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import test_signature_encoding_strict as encoding  # noqa: E402

FIXTURES = REPO_ROOT / "fixtures"
MALFORMED_FIXTURE = FIXTURES / "cgt-compact-two-segments.json"

# A number where a string belongs. It is not zero, so a verifier that only
# tests the member for truth goes on to treat it as a string.
NUMBER = 1

# A change to a container, made in place on a copy of it.
Change = Callable[[dict], None]


def set_member(member: str, value: Callable[[dict], object]) -> Change:
    """Gives `member` of the container the value that `value` makes from the container."""

    def change(container: dict) -> None:
        container[member] = value(container)

    return change


def remove_member(member: str) -> Change:
    def change(container: dict) -> None:
        del container[member]

    return change


def set_entry(index: int, value: Callable[[dict, dict], object]) -> Change:
    """Puts in place of entry `index` the value that `value` makes from the container and that entry."""

    def change(container: dict) -> None:
        entries = container["signatures"]
        entries[index] = value(container, entries[index])

    return change


def without(entry: dict, member: str) -> dict:
    return {name: value for name, value in entry.items() if name != member}


def signatures_wrong_type(container: dict) -> dict[str, Change]:
    """The changes that make `signatures` something other than an array, by the name a copy carries."""
    return {
        "signatures-number": set_member("signatures", lambda container: len(container["signatures"])),
        "signatures-string-json": set_member("signatures", lambda container: json.dumps(container["signatures"])),
        "signatures-object-entry": set_member("signatures", lambda container: container["signatures"][0]),
    }


def entry_wrong_shape(container: dict) -> dict[str, Change]:
    """The changes that give one entry of `signatures` the wrong shape, for each entry in turn."""
    changes: dict[str, Change] = {}
    for index in range(len(container["signatures"])):
        changes.update(
            {
                f"entry-{index}-null": set_entry(index, lambda container, entry: None),
                f"entry-{index}-string": set_entry(
                    index,
                    lambda container, entry: f'{entry["protected"]}.{container["payload"]}.{entry["signature"]}',
                ),
                f"entry-{index}-no-protected": set_entry(index, lambda container, entry: without(entry, "protected")),
                f"entry-{index}-no-signature": set_entry(index, lambda container, entry: without(entry, "signature")),
                f"entry-{index}-protected-number": set_entry(
                    index, lambda container, entry: {**entry, "protected": NUMBER}
                ),
                f"entry-{index}-signature-number": set_entry(
                    index, lambda container, entry: {**entry, "signature": NUMBER}
                ),
            }
        )
    return changes


def payload_wrong_shape(container: dict) -> dict[str, Change]:
    """The changes that leave `payload` something other than a string."""
    return {
        "payload-removed": remove_member("payload"),
        "payload-number": set_member("payload", lambda container: NUMBER),
    }


class GeneralContainerShapeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.category = json.loads(MALFORMED_FIXTURE.read_text(encoding="utf-8"))["expected"]["rejectCategory"]
        # Each fixture that expects ACCEPT and carries a tokenGeneral, by file name.
        cls.originals: dict[str, dict] = {}
        for path in sorted(FIXTURES.glob("*.json")):
            fixture = json.loads(path.read_text(encoding="utf-8"))
            if fixture["expected"]["verifyResult"].upper() == "ACCEPT" and "tokenGeneral" in fixture:
                cls.originals[path.name] = fixture

    def mutated(self, fixture: dict, change: Change) -> dict:
        """A copy of `fixture` with `change` made to its `tokenGeneral`, expecting a reject."""
        made = copy.deepcopy(fixture)
        change(made["tokenGeneral"])
        self.assertNotEqual(made["tokenGeneral"], fixture["tokenGeneral"], "the change left the container as it was")
        made["expected"] = {"verifyResult": "REJECT", "rejectCategory": self.category}
        return made

    def check_rejected(self, changes_for: Callable[[dict], dict[str, Change]], wanted: int) -> None:
        """Runs both verifiers over a copy of every fixture for each change and checks what they observe.

        `changes_for` gives the changes for one container, and `wanted` is how
        many of them a fixture must get at the least.
        """
        self.assertTrue(self.originals, f"no fixture under {FIXTURES} with a tokenGeneral expects ACCEPT")
        # The mutated copies, by file name, and for each the fixture and the change it is made from.
        copies: dict[str, dict] = {}
        made_from: dict[str, tuple[str, str]] = {}
        for original, fixture in self.originals.items():
            changes = changes_for(fixture["tokenGeneral"])
            self.assertGreaterEqual(len(changes), wanted, f"{original} does not get every change")
            for mutation, change in changes.items():
                name = f"{Path(original).stem}.{mutation}.json"
                copies[name] = self.mutated(fixture, change)
                made_from[name] = (original, mutation)
        files = {**self.originals, **copies}
        self.assertEqual(len(files), len(self.originals) + len(copies), "two files have one name")
        with tempfile.TemporaryDirectory() as tmp:
            for name, fixture in files.items():
                (Path(tmp) / name).write_text(json.dumps(fixture), encoding="utf-8")
            runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in encoding.COMMANDS.items()
            }
        self.assertEqual(sorted(runs), ["node", "python"])
        verdicts = {}
        for verifier, run in runs.items():
            stdout = run.stdout.decode("utf-8")
            stderr = run.stderr.decode("utf-8", "replace")
            verdicts[verifier] = encoding.observed_verdicts(stdout)
            with self.subTest(verifier=verifier, check="no crash"):
                self.assertIsNone(
                    encoding.UNCAUGHT_RE.search(stdout + "\n" + stderr), f"uncaught error\n{stderr[-2000:]}"
                )
                self.assertEqual(stderr, "")
                self.assertEqual(sorted(verdicts[verifier]), sorted(files), "not every file was reported")
            with self.subTest(verifier=verifier, check="exit status"):
                self.assertEqual(run.returncode, 0, "a file did not get the verdict it expects")
            for name in self.originals:
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(verdicts[verifier].get(name, "(not reported)"), "ACCEPT")
            for name, (original, mutation) in made_from.items():
                with self.subTest(verifier=verifier, fixture=original, mutation=mutation):
                    observed = verdicts[verifier].get(name, "(not reported)")
                    self.assertNotEqual(observed, "ACCEPT", "a token in a wrongly shaped container was accepted")
                    # A verify error, which is a crash the verifier caught, is not a reject either.
                    self.assertTrue(
                        observed.startswith(f"REJECT[{self.category}: "),
                        f"expected a reject with {self.category}, observed: {observed}",
                    )
        for name, (original, mutation) in made_from.items():
            with self.subTest(fixture=original, mutation=mutation):
                self.assertEqual(
                    verdicts["node"].get(name), verdicts["python"].get(name), "the two verifiers differ"
                )

    def test_signatures_wrong_type(self) -> None:
        self.check_rejected(signatures_wrong_type, wanted=3)

    def test_entry_wrong_shape(self) -> None:
        # Six changes to an entry, and a fixture in this form has an entry at the least.
        self.check_rejected(entry_wrong_shape, wanted=6)

    def test_payload_wrong_shape(self) -> None:
        self.check_rejected(payload_wrong_shape, wanted=2)


if __name__ == "__main__":
    unittest.main()
