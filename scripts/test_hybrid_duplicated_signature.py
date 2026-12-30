#!/usr/bin/env python3
"""Tests that both reference verifiers reject a valid hybrid fixture once one signature entry is replaced by a copy of the other.

A hybrid token carries, in `tokenGeneral.signatures`, one Ed25519 entry and one
ML-DSA-65 entry, and both families must be present and verify (AAP-SPEC §8.2,
§9.4). fixtures/cgt-hybrid-missing-ed25519.json and
fixtures/cgt-hybrid-missing-mldsa65.json pin a token that lacks one of the two
entries. A token with one entry twice is another case: it still carries two
well-formed entries, each of which verifies, so a verifier that counted the
signatures and did not check that both algorithms are there would accept it.

For each file in fixtures/ that is hybrid (its name holds "-hybrid-" and it
carries a `tokenGeneral`) and expects ACCEPT these tests write two copies, each
with one change:

  - mldsa65-replaced-by-ed25519: the ML-DSA-65 entry is an exact copy of the
    Ed25519 entry, so the token carries two Ed25519 signatures and no ML-DSA-65
    signature;
  - ed25519-replaced-by-mldsa65: the Ed25519 entry is an exact copy of the
    ML-DSA-65 entry, so the token carries two ML-DSA-65 signatures and no
    Ed25519 signature;

run each verifier over the copies, and check that it observes a reject for every
one, with the reject category the fixture for the missing entry pins, and that
it prints no stack trace or uncaught exception. Nothing else in a copy changes,
`expected` included, so the verifiers report each copy as a FAIL; what is read
here is the verdict they observed. An unchanged copy of each fixture goes
through the same run and must be accepted, so a reject comes from the repeated
entry alone.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, and when there is no hybrid fixture that
expects ACCEPT to change.

Usage:
    python3 scripts/test_hybrid_duplicated_signature.py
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
ED25519, MLDSA65 = "EdDSA", "ML-DSA-65"  # the alg each family's entry names

# The mutations, by the name a copy carries: the alg of the entry that is
# replaced, the alg of the entry it becomes a copy of, and the fixture that pins
# the reject category of a token without the replaced entry's family.
MUTATIONS = {
    "mldsa65-replaced-by-ed25519": (MLDSA65, ED25519, FIXTURES / "cgt-hybrid-missing-mldsa65.json"),
    "ed25519-replaced-by-mldsa65": (ED25519, MLDSA65, FIXTURES / "cgt-hybrid-missing-ed25519.json"),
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


def with_entry_replaced(fixture: dict, replaced: str, source: str) -> dict:
    """A copy of `fixture` in which the entry naming alg `replaced` is an exact copy of the one naming `source`."""
    algs = suites(fixture)
    mutated = copy.deepcopy(fixture)
    entries = mutated["tokenGeneral"]["signatures"]
    entries[algs.index(replaced)] = copy.deepcopy(entries[algs.index(source)])
    return mutated


def pinned_category(path: Path) -> str:
    return json.loads(path.read_text(encoding="utf-8"))["expected"]["rejectCategory"]


class HybridDuplicatedSignatureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Each hybrid fixture that expects ACCEPT, by file name.
        cls.originals: dict[str, dict] = {}
        for path in sorted(FIXTURES.glob("*-hybrid-*.json")):
            fixture = json.loads(path.read_text(encoding="utf-8"))
            if fixture["expected"]["verifyResult"].upper() == "ACCEPT" and "tokenGeneral" in fixture:
                cls.originals[path.name] = fixture
        if not cls.originals:
            raise AssertionError(f"no hybrid fixture under {FIXTURES} expects ACCEPT, so there is nothing to mutate")
        for name, fixture in cls.originals.items():
            # One entry of each family, or "the Ed25519 entry" names no one entry.
            if sorted(suites(fixture)) != sorted([ED25519, MLDSA65]):
                raise AssertionError(f"{name}: its signatures name {suites(fixture)}, not one {ED25519} and one {MLDSA65}")
        # The mutated copies, by file name.
        cls.copies: dict[str, Copy] = {}
        for name, fixture in cls.originals.items():
            for mutation, (replaced, source, pin) in MUTATIONS.items():
                cls.copies[f"{Path(name).stem}.{mutation}.json"] = Copy(
                    name, mutation, pinned_category(pin), with_entry_replaced(fixture, replaced, source)
                )
        files = {**cls.originals, **{name: made.fixture for name, made in cls.copies.items()}}
        with tempfile.TemporaryDirectory() as tmp:
            for name, fixture in files.items():
                (Path(tmp) / name).write_text(json.dumps(fixture), encoding="utf-8")
            cls.runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in encoding.COMMANDS.items()
            }
        cls.verdicts = {
            verifier: encoding.observed_verdicts(run.stdout.decode("utf-8")) for verifier, run in cls.runs.items()
        }

    def test_every_hybrid_valid_fixture_has_both_copies(self) -> None:
        self.assertGreater(len(self.originals), 0, f"no hybrid fixture under {FIXTURES} expects ACCEPT")
        self.assertEqual(len(self.copies), len(MUTATIONS) * len(self.originals))
        for name, fixture in self.originals.items():
            with self.subTest(fixture=name):
                # tokenForm selects the token the verifiers judge.
                self.assertEqual(fixture["tokenForm"], "general", "the verifiers do not read its tokenGeneral")
                made = {made.mutation for made in self.copies.values() if made.original == name}
                self.assertEqual(made, set(MUTATIONS))

    def test_a_copy_differs_from_its_fixture_by_one_entry_that_repeats_the_other(self) -> None:
        for name, made in self.copies.items():
            with self.subTest(copy=name):
                original = self.originals[made.original]
                replaced, source, _ = MUTATIONS[made.mutation]
                before = original["tokenGeneral"]["signatures"]
                after = made.fixture["tokenGeneral"]["signatures"]
                kept = suites(original).index(source)
                self.assertEqual(len(after), len(before))
                self.assertEqual(after, [before[kept]] * len(before))
                self.assertEqual(suites(made.fixture), [source] * len(before))
                self.assertNotIn(replaced, suites(made.fixture))
                # Nothing but that entry changes, `expected` included.
                restored = copy.deepcopy(made.fixture)
                restored["tokenGeneral"]["signatures"] = copy.deepcopy(before)
                self.assertEqual(restored, original)

    def test_no_file_under_fixtures_is_written(self) -> None:
        for name in self.copies:
            with self.subTest(copy=name):
                self.assertFalse((FIXTURES / name).exists(), "a mutated copy is in fixtures/")

    def test_neither_verifier_crashes_and_each_reports_every_file(self) -> None:
        self.assertEqual(sorted(self.runs), ["node", "python"])
        files = [*self.originals, *self.copies]
        for verifier, run in self.runs.items():
            with self.subTest(verifier=verifier):
                stdout = run.stdout.decode("utf-8")
                stderr = run.stderr.decode("utf-8", "replace")
                self.assertIsNone(
                    encoding.UNCAUGHT_RE.search(stdout + "\n" + stderr), f"uncaught error\n{stderr[-2000:]}"
                )
                self.assertEqual(stderr, "")
                self.assertEqual(sorted(self.verdicts[verifier]), sorted(files), "not every file was reported")

    def test_both_verifiers_accept_the_unchanged_fixtures(self) -> None:
        for verifier, verdicts in self.verdicts.items():
            for name in self.originals:
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(verdicts.get(name, "(not reported)"), "ACCEPT")

    def test_both_verifiers_reject_every_copy(self) -> None:
        self.assertTrue(self.copies, "there is no mutated copy")
        for verifier, verdicts in self.verdicts.items():
            for name, made in self.copies.items():
                with self.subTest(verifier=verifier, fixture=made.original, mutation=made.mutation):
                    observed = verdicts.get(name, "(not reported)")
                    self.assertNotEqual(
                        observed, "ACCEPT", "a hybrid token with one family's signature twice was accepted"
                    )
                    # A verify error, which is a crash the verifier caught, is not a reject either.
                    self.assertTrue(
                        observed.startswith(f"REJECT[{made.category}: "),
                        f"expected a reject with {made.category}, observed: {observed}",
                    )

    def test_the_two_verifiers_observe_the_same(self) -> None:
        for name, made in self.copies.items():
            with self.subTest(fixture=made.original, mutation=made.mutation):
                self.assertEqual(
                    self.verdicts["node"].get(name), self.verdicts["python"].get(name), "the two verifiers differ"
                )


if __name__ == "__main__":
    unittest.main()
