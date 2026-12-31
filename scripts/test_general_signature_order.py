#!/usr/bin/env python3
"""Tests that both reference verifiers agree on every general and hybrid fixture once its signatures array is reversed.

A token in JWS General JSON form carries its signatures in the array
`tokenGeneral.signatures`, and each entry names its own alg and kid in its
protected header. An implementation may emit a hybrid token with the ML-DSA-65
entry first and the Ed25519 entry second, where the fixtures have them the other
way round. A verifier that picked a signature by its position and not by its
protected header would judge the two differently.

For every file in fixtures/ that carries a `tokenGeneral` with two or more
entries in `signatures` these tests write a copy with those entries in reverse
order and every other member unchanged, `expected` included, run each verifier
over the copies, and check that

  - the two verifiers print the same entry for every copy (the PASS or FAIL
    word, the expected line and the observed line, reason included);
  - both observe a reject for every copy of a must-reject fixture;
  - both observe VALID_COPY_VERDICT for every copy of a valid fixture.

The verifiers accept either order: a valid general or hybrid token stays
accepted when its signatures array is reversed.

What is read is the verdict each verifier prints, not its exit code. The reject
category of a copy is not pinned here, only that the verifiers agree on it.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, and when there is no valid hybrid fixture
or no must-reject fixture to reverse.

Usage:
    python3 scripts/test_general_signature_order.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import test_fixture_file_formatting as formatting  # noqa: E402

FIXTURES = REPO_ROOT / "fixtures"
ED25519, MLDSA65 = "EdDSA", "ML-DSA-65"  # the alg each family's entry names
# What both verifiers observe for a valid fixture whose signatures are reversed.
VALID_COPY_VERDICT = "ACCEPT"
# The three lines of an entry; the last one holds the observed verdict.
WHOLE_ENTRY_RE = r"\A(PASS|FAIL)  [^\n]+\n {7}expected: [^\n]+\n {7}observed: [^\n]+\Z"
OBSERVED_PREFIX = "       observed: "


def has_signatures_to_reverse(fixture: dict) -> bool:
    token = fixture.get("tokenGeneral")
    signatures = token.get("signatures") if isinstance(token, dict) else None
    return isinstance(signatures, list) and len(signatures) >= 2


def with_signatures_reversed(text: str) -> str:
    """The fixture file `text` with the entries of its signatures array in reverse order."""
    fixture = json.loads(text)
    fixture["tokenGeneral"]["signatures"].reverse()
    return json.dumps(fixture, ensure_ascii=False, indent=2) + "\n"


def suites(text: str) -> list[str]:
    """The alg each entry of the signatures array names in its protected header, in order."""
    headers = [entry["protected"] for entry in json.loads(text)["tokenGeneral"]["signatures"]]
    return [json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))["alg"] for header in headers]


def observed(entry: str | None) -> str:
    """The verdict a verifier's entry says it observed, or the whole entry when it gives none."""
    if entry is None:
        return "(no entry)"
    last = entry.split("\n")[-1]
    return last.removeprefix(OBSERVED_PREFIX) if last.startswith(OBSERVED_PREFIX) else entry


class GeneralSignatureOrderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # The text of each fixture with an order to reverse, and of its copy, by file name.
        cls.originals: dict[str, str] = {}
        cls.valid: list[str] = []
        cls.must_reject: list[str] = []
        for path in sorted(FIXTURES.glob("*.json")):
            text = path.read_bytes().decode("utf-8")
            fixture = json.loads(text)
            if has_signatures_to_reverse(fixture):
                cls.originals[path.name] = text
                accepts = fixture["expected"]["verifyResult"].upper() == "ACCEPT"
                (cls.valid if accepts else cls.must_reject).append(path.name)
        cls.copies = {name: with_signatures_reversed(text) for name, text in cls.originals.items()}
        with tempfile.TemporaryDirectory(prefix="aap-signature-order-") as tmp:
            folder = Path(tmp).resolve()
            for name, text in cls.copies.items():
                (folder / name).write_bytes(text.encode("utf-8"))
            cls.reports = {verifier: formatting.run(verifier, folder) for verifier in formatting.VERIFIERS}

    def test_there_is_a_valid_hybrid_copy_and_a_must_reject_copy(self) -> None:
        hybrid = [name for name in self.valid if suites(self.copies[name]) == [MLDSA65, ED25519]]
        self.assertTrue(hybrid, "no copy of a valid hybrid fixture has the ML-DSA-65 entry first, Ed25519 second")
        self.assertTrue(self.must_reject, "there is no copy of a must-reject fixture")

    def test_a_copy_differs_from_its_fixture_by_the_order_of_its_signatures_alone(self) -> None:
        for name, text in self.copies.items():
            with self.subTest(fixture=name):
                # Number literals are compared as they are written.
                original, copy = (formatting.literal_data(t) for t in (self.originals[name], text))
                self.assertNotEqual(copy, original, "the order did not change")
                original["tokenGeneral"]["signatures"] = original["tokenGeneral"]["signatures"][::-1]
                self.assertEqual(copy, original, "more than the order of the signatures changed")
                self.assertEqual(formatting.member_orders(copy), formatting.member_orders(original))

    def test_each_verifier_prints_a_whole_entry_for_every_copy(self) -> None:
        self.assertEqual(sorted(self.reports), ["node", "python"])
        for verifier, report in self.reports.items():
            with self.subTest(verifier=verifier):
                self.assertEqual(sorted(report.entries), sorted(self.copies), report.output)
            for name, entry in report.entries.items():
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertRegex(entry, WHOLE_ENTRY_RE)

    def test_the_two_verifiers_print_the_same_entry_for_every_copy(self) -> None:
        for name in self.copies:
            with self.subTest(fixture=name):
                node, python = (self.reports[verifier].entries.get(name) for verifier in ("node", "python"))
                self.assertIsNotNone(node, "the Node verifier printed no entry")
                self.assertEqual(node, python, "the two verifiers differ")

    def test_both_verifiers_reject_every_copy_of_a_must_reject_fixture(self) -> None:
        for verifier, report in self.reports.items():
            for name in self.must_reject:
                with self.subTest(verifier=verifier, fixture=name):
                    # A verify error, which is a crash the verifier caught, is not a reject.
                    self.assertRegex(observed(report.entries.get(name)), r"\AREJECT\[")

    def test_both_verifiers_give_every_copy_of_a_valid_fixture_the_pinned_verdict(self) -> None:
        for verifier, report in self.reports.items():
            for name in self.valid:
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(observed(report.entries.get(name)), VALID_COPY_VERDICT)


if __name__ == "__main__":
    unittest.main()
