#!/usr/bin/env python3
"""Tests that both reference verifiers reject a valid general or hybrid fixture once its signatures array is emptied or removed.

A token in JWS General JSON form carries its signatures in the array
`tokenGeneral.signatures`, and every entry must verify (AAP-SPEC §9.4). A
verifier that only checks that every entry present verifies accepts a token with
no entry at all, which nobody signed, and one that only counts the entries
accepts a hybrid token with one suite's signature twice and the other's not at
all. The other mutation tests change what an entry holds; these change the
array. For each file in fixtures/ that expects ACCEPT and carries a
`tokenGeneral` they write copies in which `signatures` is

  - emptied: an empty array;
  - removed: not a member of `tokenGeneral`;
  - null, empty-string, string, empty-object, object: that JSON value and not an
    array. The string is the first entry's signature, and the object holds the
    entries under the keys "0", "1" and so on;
  - only-entry-N, for a hybrid fixture (one whose entries name both signature
    suites) and each of its entries: as many copies of entry N as there were
    entries, so each signature verifies and the count is unchanged, but the
    other suite's signature is missing;

run each verifier over the copies, and check that it observes a reject for every
one, that it prints no stack trace or uncaught exception, and that the two
verifiers observe the same. The reject category is the one
fixtures/cgt-compact-two-segments.json pins for a malformed token, and for
only-entry-N the one fixtures/cgt-hybrid-missing-mldsa65.json pins.

`expected` in a copy is a reject with that category, and nothing else in it
changes. An unchanged copy of each fixture goes through the same run and must be
accepted, so a reject comes from the array alone, and each verifier must exit 0.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, and when there is no general or no hybrid
fixture to change.

Usage:
    python3 scripts/test_general_signatures_array.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import test_signature_encoding_strict as encoding  # noqa: E402

FIXTURES = REPO_ROOT / "fixtures"
MALFORMED_FIXTURE = FIXTURES / "cgt-compact-two-segments.json"
HYBRID_INCOMPLETE_FIXTURE = FIXTURES / "cgt-hybrid-missing-mldsa65.json"
HYBRID_SUITES = {"EdDSA", "ML-DSA-65"}

REMOVED = object()  # stands for a `signatures` member that is not there

# What takes the place of the array in a copy of any fixture, by the name the
# copy carries: from the entries the fixture has to the new value.
MUTATIONS = {
    "emptied": lambda entries: [],
    "removed": lambda entries: REMOVED,
    "null": lambda entries: None,
    "empty-string": lambda entries: "",
    "string": lambda entries: entries[0]["signature"],
    "empty-object": lambda entries: {},
    "object": lambda entries: {str(index): entry for index, entry in enumerate(entries)},
}


class Copy(NamedTuple):
    original: str  # the file name of the fixture it is made from
    mutation: str
    category: str  # the reject category it must give
    fixture: dict


def suites(fixture: dict) -> list[str]:
    """The alg each entry of the fixture's `signatures` names in its protected header."""
    headers = [entry["protected"] for entry in fixture["tokenGeneral"]["signatures"]]
    return [json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))["alg"] for header in headers]


def is_hybrid(fixture: dict) -> bool:
    return HYBRID_SUITES <= set(suites(fixture))


def with_signatures(fixture: dict, value: object, category: str) -> dict:
    """A copy of `fixture` with `value` as its `signatures`, expecting a reject with `category`."""
    mutated = copy.deepcopy(fixture)
    if value is REMOVED:
        del mutated["tokenGeneral"]["signatures"]
    else:
        mutated["tokenGeneral"]["signatures"] = copy.deepcopy(value)
    mutated["expected"] = {"verifyResult": "REJECT", "rejectCategory": category}
    return mutated


def pinned_category(path: Path) -> str:
    return json.loads(path.read_text(encoding="utf-8"))["expected"]["rejectCategory"]


class GeneralSignaturesArrayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        malformed = pinned_category(MALFORMED_FIXTURE)
        incomplete = pinned_category(HYBRID_INCOMPLETE_FIXTURE)
        # Each fixture that expects ACCEPT and carries a tokenGeneral, by file name.
        cls.originals: dict[str, dict] = {}
        # The mutated copies, by file name.
        cls.copies: dict[str, Copy] = {}
        for path in sorted(FIXTURES.glob("*.json")):
            fixture = json.loads(path.read_text(encoding="utf-8"))
            if fixture["expected"]["verifyResult"].upper() != "ACCEPT" or "tokenGeneral" not in fixture:
                continue
            cls.originals[path.name] = fixture
            entries = fixture["tokenGeneral"]["signatures"]
            values = {name: (mutate(entries), malformed) for name, mutate in MUTATIONS.items()}
            if is_hybrid(fixture):
                for index, entry in enumerate(entries):
                    values[f"only-entry-{index}"] = ([entry] * len(entries), incomplete)
            for name, (value, category) in values.items():
                cls.copies[f"{path.stem}.signatures-{name}.json"] = Copy(
                    path.name, name, category, with_signatures(fixture, value, category)
                )

    def test_a_general_and_a_hybrid_fixture_are_covered_by_every_mutation(self) -> None:
        hybrid = [name for name, fixture in self.originals.items() if is_hybrid(fixture)]
        general = [name for name in self.originals if name not in hybrid]
        self.assertGreater(len(general), 0, f"no general fixture under {FIXTURES} expects ACCEPT")
        self.assertGreater(len(hybrid), 0, f"no hybrid fixture under {FIXTURES} expects ACCEPT")
        for name, fixture in self.originals.items():
            with self.subTest(fixture=name):
                # tokenForm selects the token the verifiers judge.
                self.assertEqual(fixture["tokenForm"], "general", "the verifiers do not read its tokenGeneral")
                wanted = set(MUTATIONS)
                if name in hybrid:
                    wanted |= {f"only-entry-{index}" for index in range(len(suites(fixture)))}
                made = {made.mutation for made in self.copies.values() if made.original == name}
                self.assertEqual(made, wanted)

    def test_a_hybrid_copy_with_one_entry_repeated_keeps_the_count_and_lacks_a_suite(self) -> None:
        repeated = {name: made for name, made in self.copies.items() if made.mutation.startswith("only-entry-")}
        self.assertTrue(repeated, "there is no copy with one entry repeated")
        for name, made in repeated.items():
            with self.subTest(copy=name):
                before, after = suites(self.originals[made.original]), suites(made.fixture)
                self.assertEqual(len(after), len(before))
                self.assertEqual(len(set(after)), 1)
                self.assertLess(set(after), set(before))

    def test_both_verifiers_reject_every_copy_and_accept_the_unchanged_fixtures(self) -> None:
        self.assertTrue(self.copies, f"no fixture under {FIXTURES} with a tokenGeneral expects ACCEPT")
        files = {**self.originals, **{name: made.fixture for name, made in self.copies.items()}}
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
            for name, made in self.copies.items():
                with self.subTest(verifier=verifier, fixture=made.original, mutation=made.mutation):
                    observed = verdicts[verifier].get(name, "(not reported)")
                    self.assertNotEqual(observed, "ACCEPT", "a token without the signatures it needs was accepted")
                    # A verify error, which is a crash the verifier caught, is not a reject either.
                    self.assertTrue(
                        observed.startswith(f"REJECT[{made.category}: "),
                        f"expected a reject with {made.category}, observed: {observed}",
                    )
        for name, made in self.copies.items():
            with self.subTest(fixture=made.original, mutation=made.mutation):
                self.assertEqual(
                    verdicts["node"].get(name), verdicts["python"].get(name), "the two verifiers differ"
                )


if __name__ == "__main__":
    unittest.main()
