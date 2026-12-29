#!/usr/bin/env python3
"""Tests that both reference verifiers reject every valid fixture once a signature is emptied, truncated or extended.

test_tampered_signature_rejected.py alters a signature and keeps its length, and
test_signature_encoding_strict.py writes the same bytes another way. These tests
change the length: a signature library may raise on a signature of the wrong
length instead of returning false, and a verifier that ignores missing or extra
bytes, or takes an empty signature for a valid one, accepts a token nobody
signed. For each file in fixtures/ that expects ACCEPT they write copies with
one signature changed, the third segment of a compact `token` or the `signature`
of one entry of a `tokenGeneral` (each entry in turn, so both of a hybrid token),

  - emptied: the signature is the empty string;
  - last-byte-removed: the decoded signature is truncated by one byte;
  - half-length: the decoded signature is truncated to half its length;
  - byte-appended: one zero byte is appended to the decoded signature;

run each verifier over the copies, and check that it observes a reject for every
one and prints no stack trace or uncaught exception. Each changed signature is
unpadded base64url again, so its length is the only defect. The reject category
is the one fixtures/cgt-compact-bad-signature.json pins, except for an emptied
signature: the verifiers do not read an empty string as base64url, so that one
has the category fixtures/cgt-compact-segment-not-base64url.json pins.

Nothing else in a copy changes, `expected` included, so the verifiers report
each copy as a FAIL; what is read here is the verdict they observed. An
unchanged copy of each fixture goes through the same run and must be accepted,
so a reject comes from the length alone.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, and when there is no fixture to change.

Usage:
    python3 scripts/test_signature_length_mutation.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import test_signature_encoding_strict as encoding  # noqa: E402

FIXTURES = REPO_ROOT / "fixtures"
BAD_SIGNATURE_FIXTURE = FIXTURES / "cgt-compact-bad-signature.json"
NOT_BASE64URL_FIXTURE = FIXTURES / "cgt-compact-segment-not-base64url.json"


class Mutation(NamedTuple):
    apply: Callable[[bytes], bytes]  # from the decoded signature to the bytes that replace it
    category_from: Path  # the fixture that pins the reject category


MUTATIONS = {
    "emptied": Mutation(lambda raw: b"", NOT_BASE64URL_FIXTURE),
    "last-byte-removed": Mutation(lambda raw: raw[:-1], BAD_SIGNATURE_FIXTURE),
    "half-length": Mutation(lambda raw: raw[: len(raw) // 2], BAD_SIGNATURE_FIXTURE),
    "byte-appended": Mutation(lambda raw: raw + b"\x00", BAD_SIGNATURE_FIXTURE),
}


class Copy(NamedTuple):
    original: str  # the file name of the fixture it is made from
    index: int  # which of the token's signatures is changed
    mutation: str
    text: str


def decode(signature: str) -> bytes:
    return base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))


def encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class SignatureLengthTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # The reject category each mutation must give, by mutation name.
        cls.categories = {
            name: json.loads(mutation.category_from.read_text(encoding="utf-8"))["expected"]["rejectCategory"]
            for name, mutation in MUTATIONS.items()
        }
        # The text of each fixture that expects ACCEPT, by file name.
        cls.originals: dict[str, str] = {}
        # The mutated copies, by file name.
        cls.copies: dict[str, Copy] = {}
        for path in sorted(FIXTURES.glob("*.json")):
            text = path.read_bytes().decode("utf-8")
            fixture = json.loads(text)
            if fixture["expected"]["verifyResult"].upper() != "ACCEPT":
                continue
            cls.originals[path.name] = text
            for index, signature in enumerate(encoding.signatures(fixture)):
                for name, mutation in MUTATIONS.items():
                    mutated = encode(mutation.apply(decode(signature)))
                    cls.copies[f"{path.stem}.signature-{index}.{name}.json"] = Copy(
                        path.name, index, name, encoding.with_signature(text, index, mutated)
                    )

    def test_each_copy_changes_the_length_of_one_signature_and_nothing_else(self) -> None:
        self.assertTrue(self.originals, f"no fixture under {FIXTURES} expects ACCEPT")
        for name, text in self.originals.items():
            with self.subTest(fixture=name):
                before = encoding.signatures(json.loads(text))
                self.assertTrue(before, "the fixture carries no signature to change")
                copies = [copy for copy in self.copies.values() if copy.original == name]
                self.assertEqual(len(copies), len(before) * len(MUTATIONS))
        for name, copy in self.copies.items():
            with self.subTest(copy=name):
                original_text = self.originals[copy.original]
                before = encoding.signatures(json.loads(original_text))
                after = encoding.signatures(json.loads(copy.text))
                raw, changed = decode(before[copy.index]), decode(after[copy.index])
                lengths = {
                    "emptied": 0,
                    "last-byte-removed": len(raw) - 1,
                    "half-length": len(raw) // 2,
                    "byte-appended": len(raw) + 1,
                }
                self.assertEqual(len(changed), lengths[copy.mutation])
                self.assertNotEqual(len(changed), len(raw))
                shared = min(len(raw), len(changed))
                self.assertEqual(changed[:shared], raw[:shared], "the bytes kept differ")
                # Both are canonical base64url, so the encoding is not a second defect.
                self.assertEqual(encode(raw), before[copy.index])
                self.assertEqual(encode(changed), after[copy.index])
                # With the signature put back, the copy is the fixture again.
                restored = json.loads(copy.text)
                if restored["tokenForm"] == "general":
                    restored["tokenGeneral"]["signatures"][copy.index]["signature"] = before[copy.index]
                else:
                    restored["token"] = restored["token"].rpartition(".")[0] + "." + before[copy.index]
                self.assertEqual(restored, json.loads(original_text))

    def test_both_verifiers_reject_every_mutated_copy_and_accept_the_unchanged_fixtures(self) -> None:
        self.assertTrue(self.copies, f"no fixture under {FIXTURES} expects ACCEPT")
        files = {**self.originals, **{name: copy.text for name, copy in self.copies.items()}}
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in files.items():
                (Path(tmp) / name).write_bytes(text.encode("utf-8"))
            runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in encoding.COMMANDS.items()
            }
        self.assertEqual(sorted(runs), ["node", "python"])
        for verifier, run in runs.items():
            stdout = run.stdout.decode("utf-8")
            stderr = run.stderr.decode("utf-8", "replace")
            verdicts = encoding.observed_verdicts(stdout)
            with self.subTest(verifier=verifier, check="no crash"):
                self.assertIsNone(
                    encoding.UNCAUGHT_RE.search(stdout + "\n" + stderr), f"uncaught error\n{stderr[-2000:]}"
                )
                self.assertEqual(stderr, "")
                self.assertEqual(sorted(verdicts), sorted(files), "not every file was reported")
            for name in self.originals:
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(verdicts.get(name, "(not reported)"), "ACCEPT")
            for name, copy in self.copies.items():
                with self.subTest(verifier=verifier, fixture=copy.original, copy=name):
                    observed = verdicts.get(name, "(not reported)")
                    category = self.categories[copy.mutation]
                    self.assertTrue(
                        observed.startswith(f"REJECT[{category}: "),
                        f"expected a reject with {category}, observed: {observed}",
                    )


if __name__ == "__main__":
    unittest.main()
