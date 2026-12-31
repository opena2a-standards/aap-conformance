#!/usr/bin/env python3
"""Tests that both reference verifiers reject every valid fixture once its signature is swapped for another valid fixture's.

The other signature tests change a signature until it is no signature at all:
test_tampered_signature_rejected.py alters its bytes,
test_signature_length_mutation.py empties, truncates or extends it,
test_signature_encoding_strict.py writes it in another encoding, and
test_hybrid_duplicated_signature.py copies an entry inside one token. These
tests leave it a genuine signature: well formed, of the right length, made with
the alg its header names, but made over a different token. A verifier that
checked a signature's form and not that it covers this token's protected header
and payload would accept it.

For each file in fixtures/ that expects ACCEPT they write one copy per
signature, the third segment of a compact `token` or the `signature` of one
entry of a `tokenGeneral` (each entry in turn, so both of a hybrid token), in
which that signature is replaced by a donor: the signature of another fixture
that expects ACCEPT, made with the same alg (an Ed25519 donor for an Ed25519
signature, an ML-DSA-65 donor for an ML-DSA-65 one) over a different signing
input, the protected header and the payload as the token carries them. A donor
is the signature of a compact fixture or of one entry of a general or hybrid
one, and one made under the same kid is taken before any other, so wherever
the set allows it the donor is a signature the trusted key itself made.

They run each verifier over the copies and check that it observes a reject for
every one, that it prints no stack trace or uncaught exception, and that the two
verifiers give the same reject category. Nothing else in a copy changes, header,
payload, verifierState, clock, delegator token, presenter proof and `expected`
included, so the verifiers report each copy as a FAIL; what is read here is the
verdict they observed. An unchanged copy of each fixture goes through the same
run and must be accepted, so a reject comes from the foreign signature alone,
and so each donor is a signature both verifiers take as genuine.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, when there is no fixture to change, and
when a signature has no donor.

Usage:
    python3 scripts/test_foreign_signature.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import json
import re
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
# The category of an observed reject: "REJECT[BAD_SIGNATURE: ..." gives BAD_SIGNATURE.
REJECT_RE = re.compile(r"REJECT\[([A-Z0-9_]+): ")


class Signature(NamedTuple):
    fixture: str  # the file name of the fixture that carries it
    index: int  # which of that fixture's token's signatures it is
    alg: str
    kid: str | None
    signing_input: str  # the protected header and the payload it is made over, as the token carries them
    value: str


class Copy(NamedTuple):
    target: Signature  # the signature that is replaced
    donor: Signature  # the signature that replaces it
    text: str


def decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def signatures_of(name: str, fixture: dict) -> list[Signature]:
    """Each signature of the token the fixture has a verifier judge, with what it is made over."""
    if fixture["tokenForm"] == "general":
        payload = fixture["tokenGeneral"]["payload"]
        parts = [(entry["protected"], payload, entry["signature"]) for entry in fixture["tokenGeneral"]["signatures"]]
    else:
        parts = [tuple(fixture["token"].split("."))]
    found = []
    for index, (protected, payload, value) in enumerate(parts):
        header = json.loads(decode(protected))
        found.append(Signature(name, index, header["alg"], header.get("kid"), f"{protected}.{payload}", value))
    return found


def donor_for(target: Signature, pool: list[Signature]) -> Signature:
    """A signature of another fixture, of the target's alg, over another signing input; of the target's kid if one is."""
    candidates = [
        signature
        for signature in pool
        if signature.fixture != target.fixture
        and signature.alg == target.alg
        and signature.signing_input != target.signing_input
        and signature.value != target.value
    ]
    if not candidates:
        raise AssertionError(
            f"{target.fixture}: no other valid fixture carries a {target.alg} signature over a different signing input"
        )
    same_key = [signature for signature in candidates if signature.kid == target.kid]
    return (same_key or candidates)[0]


class ForeignSignatureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # The text of each fixture that expects ACCEPT, by file name.
        cls.originals: dict[str, str] = {}
        # Every signature those fixtures carry: the ones to replace, and the donors.
        cls.pool: list[Signature] = []
        for path in sorted(FIXTURES.glob("*.json")):
            text = path.read_bytes().decode("utf-8")
            fixture = json.loads(text)
            if fixture["expected"]["verifyResult"].upper() != "ACCEPT":
                continue
            cls.originals[path.name] = text
            cls.pool.extend(signatures_of(path.name, fixture))
        if not cls.originals:
            raise AssertionError(f"no fixture under {FIXTURES} expects ACCEPT, so there is nothing to mutate")
        # The mutated copies, by file name: one for each signature of each fixture.
        cls.copies: dict[str, Copy] = {}
        for target in cls.pool:
            donor = donor_for(target, cls.pool)
            cls.copies[f"{Path(target.fixture).stem}.signature-{target.index}.foreign.json"] = Copy(
                target, donor, encoding.with_signature(cls.originals[target.fixture], target.index, donor.value)
            )
        files = {**cls.originals, **{name: made.text for name, made in cls.copies.items()}}
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in files.items():
                (Path(tmp) / name).write_bytes(text.encode("utf-8"))
            cls.runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in encoding.COMMANDS.items()
            }
        cls.verdicts = {
            verifier: encoding.observed_verdicts(run.stdout.decode("utf-8")) for verifier, run in cls.runs.items()
        }

    def test_every_signature_of_every_valid_fixture_has_a_copy(self) -> None:
        self.assertEqual(len(self.copies), len(self.pool), "two copies share a file name")
        for name, text in self.originals.items():
            with self.subTest(fixture=name):
                carried = encoding.signatures(json.loads(text))
                self.assertTrue(carried, "the fixture carries no signature to replace")
                replaced = sorted(made.target.index for made in self.copies.values() if made.target.fixture == name)
                self.assertEqual(replaced, list(range(len(carried))))
                pooled = [signature.value for signature in self.pool if signature.fixture == name]
                self.assertEqual(pooled, carried)

    def test_there_is_a_copy_for_each_alg_the_valid_fixtures_use(self) -> None:
        algs = {signature.alg for signature in self.pool}
        self.assertTrue(algs, f"no fixture under {FIXTURES} expects ACCEPT")
        for alg in sorted(algs):
            with self.subTest(alg=alg):
                self.assertTrue(
                    [name for name, made in self.copies.items() if made.target.alg == alg],
                    "no copy replaces a signature of this alg",
                )

    def test_a_donor_is_another_valid_fixtures_signature_of_the_same_alg_over_another_signing_input(self) -> None:
        self.assertTrue(self.copies, "there is no mutated copy")
        for name, made in self.copies.items():
            with self.subTest(copy=name):
                target, donor = made.target, made.donor
                self.assertIn(donor, self.pool)
                self.assertIn(donor.fixture, self.originals, "the donor is not from a fixture that expects ACCEPT")
                self.assertNotEqual(donor.fixture, target.fixture, "the donor is the fixture's own signature")
                self.assertEqual(donor.alg, target.alg)
                self.assertNotEqual(donor.signing_input, target.signing_input, "the donor signs the same bytes")
                self.assertNotEqual(donor.value, target.value)
                # Well formed and of the right length: canonical base64url of as many bytes.
                self.assertEqual(encode(decode(donor.value)), donor.value)
                self.assertEqual(len(decode(donor.value)), len(decode(target.value)))
                # No signature of the same key over other bytes was passed over for another key's.
                if donor.kid != target.kid:
                    same_key = [
                        signature
                        for signature in self.pool
                        if signature.fixture != target.fixture
                        and (signature.alg, signature.kid) == (target.alg, target.kid)
                        and signature.signing_input != target.signing_input
                    ]
                    self.assertEqual(same_key, [])

    def test_a_copy_differs_from_its_fixture_by_that_one_signature(self) -> None:
        self.assertTrue(self.copies, "there is no mutated copy")
        for name, made in self.copies.items():
            with self.subTest(copy=name):
                original_text = self.originals[made.target.fixture]
                original, mutated = json.loads(original_text), json.loads(made.text)
                before, after = encoding.signatures(original), encoding.signatures(mutated)
                self.assertEqual(before[made.target.index], made.target.value)
                self.assertEqual(after[made.target.index], made.donor.value)
                expected = list(before)
                expected[made.target.index] = made.donor.value
                self.assertEqual(after, expected, "another signature changed")
                # The copy still names the alg, and signs the header and payload, the fixture does.
                kept = signatures_of(name, mutated)[made.target.index]
                self.assertEqual((kept.alg, kept.kid), (made.target.alg, made.target.kid))
                self.assertEqual(kept.signing_input, made.target.signing_input)
                # With the signature put back, the copy is the fixture again, byte for byte.
                self.assertEqual(encoding.with_signature(made.text, made.target.index, made.target.value), original_text)
                # Outside the token, no member changed: verifierState and its clock, delegation, presentation, expected.
                token_member = "tokenGeneral" if original["tokenForm"] == "general" else "token"
                self.assertEqual(
                    {member: value for member, value in mutated.items() if member != token_member},
                    {member: value for member, value in original.items() if member != token_member},
                )

    def test_no_file_under_fixtures_is_written(self) -> None:
        for name in self.copies:
            with self.subTest(copy=name):
                self.assertFalse((FIXTURES / name).exists(), "a mutated copy is in fixtures/")
        for name, text in self.originals.items():
            with self.subTest(fixture=name):
                self.assertEqual((FIXTURES / name).read_bytes().decode("utf-8"), text, "a fixture changed")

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
        self.assertEqual(sorted(self.verdicts), ["node", "python"])
        for verifier, verdicts in self.verdicts.items():
            for name in self.originals:
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(verdicts.get(name, "(not reported)"), "ACCEPT")

    def test_both_verifiers_reject_every_copy(self) -> None:
        self.assertTrue(self.copies, "there is no mutated copy")
        self.assertEqual(sorted(self.verdicts), ["node", "python"])
        for verifier, verdicts in self.verdicts.items():
            for name, made in self.copies.items():
                with self.subTest(verifier=verifier, fixture=made.target.fixture, copy=name, donor=made.donor.fixture):
                    observed = verdicts.get(name, "(not reported)")
                    self.assertNotEqual(
                        observed, "ACCEPT", "a token carrying a signature made over another token was accepted"
                    )
                    # A verify error, which is a crash the verifier caught, is not a reject either.
                    self.assertIsNotNone(REJECT_RE.match(observed), f"expected a reject, observed: {observed}")

    def test_the_two_verifiers_give_the_same_reject_category(self) -> None:
        self.assertTrue(self.copies, "there is no mutated copy")
        for name, made in self.copies.items():
            with self.subTest(fixture=made.target.fixture, copy=name, donor=made.donor.fixture):
                categories = {}
                for verifier in ("node", "python"):
                    observed = self.verdicts[verifier].get(name, "(not reported)")
                    reject = REJECT_RE.match(observed)
                    self.assertIsNotNone(reject, f"{verifier} observed no reject: {observed}")
                    categories[verifier] = reject[1]
                self.assertEqual(categories["node"], categories["python"], "the two verifiers differ")


if __name__ == "__main__":
    unittest.main()
