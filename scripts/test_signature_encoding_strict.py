#!/usr/bin/env python3
"""Tests that both reference verifiers reject every valid fixture once a signature's encoding is not canonical.

An AAP token's canonical form is its JWS serialization (AAP-SPEC §9), in which
a signature is unpadded base64url. A lenient base64 decoder reads the same
signature bytes from other strings too, and because the signing input does not
hold the signature, a verifier built on one accepts a token that is not the
canonical one. For each file in fixtures/ that expects ACCEPT these tests write
copies with the encoding of one signature changed, the third segment of a
compact `token` or the `signature` of one entry of a `tokenGeneral`,

  - padded: the "=" padding standard base64 carries for that length is
    appended (a signature whose length is a multiple of four carries none, so
    it has no such copy);
  - standard-alphabet: each "-" is replaced by "+" and each "_" by "/" (a
    signature with neither has no such copy);
  - inserted-space, inserted-newline: that character, which is outside the
    base64url alphabet, is inserted in the middle of the signature;

run each verifier over the copies, and check that it observes a reject for
every one, with the reject category
fixtures/cgt-compact-segment-not-base64url.json pins, and that it prints no
stack trace or uncaught exception. Nothing else in a copy changes, `expected`
included, so the verifiers report each copy as a FAIL; what is read here is the
verdict they observed. An unchanged copy of each fixture goes through the same
run and must be accepted, so a reject comes from the encoding alone.

A character inserted inside a signature is tested, one appended to its end is
not: the Python verifier accepts a signature followed by a newline, because the
"$" of its alphabet check also matches before a final newline.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, and when there is no fixture to change or
no copy for one of the mutations.

Usage:
    python3 scripts/test_signature_encoding_strict.py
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
FIXTURES = REPO_ROOT / "fixtures"
NOT_BASE64URL_FIXTURE = FIXTURES / "cgt-compact-segment-not-base64url.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}

ENTRY_RE = re.compile(r"(?:PASS|FAIL)  (.+\.json)  [\[(]")
OBSERVED_PREFIX = "       observed: "
# What an uncaught error leaves in the output: Python's traceback header, a
# frame of a Node stack ("    at main (file:///...)") and the "Node.js v..."
# line Node prints after an uncaught error.
UNCAUGHT_RE = re.compile(r"^Traceback \(most recent call last\)|^\s+at \S|^Node\.js v\d", re.MULTILINE)


def with_inserted(signature: str, character: str) -> str:
    middle = len(signature) // 2
    return signature[:middle] + character + signature[middle:]


# Ways to write a signature's bytes in another string, by the name a copy
# carries. One that returns the signature unchanged does not apply to it.
MUTATIONS = {
    "padded": lambda signature: signature + "=" * (-len(signature) % 4),
    "standard-alphabet": lambda signature: signature.replace("-", "+").replace("_", "/"),
    "inserted-space": lambda signature: with_inserted(signature, " "),
    "inserted-newline": lambda signature: with_inserted(signature, "\n"),
}


class Copy(NamedTuple):
    original: str  # the file name of the fixture it is made from
    index: int  # which of the token's signatures is changed
    mutation: str
    text: str


def signatures(fixture: dict) -> list[str]:
    """The signature strings of the token the fixture has a verifier judge."""
    if fixture["tokenForm"] == "general":
        return [entry["signature"] for entry in fixture["tokenGeneral"]["signatures"]]
    return [fixture["token"].split(".")[2]]


def with_signature(text: str, index: int, signature: str) -> str:
    """The fixture file `text` with `signature` as its token's signature `index` and every other byte kept."""
    fixture = json.loads(text)
    if fixture["tokenForm"] == "general":
        old, new = signatures(fixture)[index], signature
    else:
        header, payload, _ = fixture["token"].split(".")
        old, new = fixture["token"], f"{header}.{payload}.{signature}"
    if text.count(json.dumps(old)) != 1:
        raise ValueError(f"{fixture['name']}: the value to replace is not in the file exactly once")
    return text.replace(json.dumps(old), json.dumps(new))


def lenient_decode(signature: str) -> bytes:
    """The bytes a decoder reads that admits both alphabets, optional padding and foreign characters."""
    characters = re.sub(r"[^A-Za-z0-9+/]", "", signature.replace("-", "+").replace("_", "/"))
    return base64.b64decode(characters + "=" * (-len(characters) % 4))


def observed_verdicts(stdout: str) -> dict[str, str]:
    """What a verifier observed for each file, by file name, from its standard output.

    A file it reported without an observed verdict (a load or verify error) maps
    to the line that reports it.
    """
    verdicts: dict[str, str] = {}
    current = None
    for line in stdout.splitlines():
        entry = ENTRY_RE.match(line)
        if entry:
            current = Path(entry[1]).name
            verdicts[current] = line
        elif current is not None and line.startswith(OBSERVED_PREFIX):
            verdicts[current] = line.removeprefix(OBSERVED_PREFIX)
    return verdicts


class SignatureEncodingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.category = json.loads(NOT_BASE64URL_FIXTURE.read_text(encoding="utf-8"))["expected"]["rejectCategory"]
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
            for index, signature in enumerate(signatures(fixture)):
                for mutation, mutate in MUTATIONS.items():
                    mutated = mutate(signature)
                    if mutated != signature:
                        cls.copies[f"{path.stem}.signature-{index}.{mutation}.json"] = Copy(
                            path.name, index, mutation, with_signature(text, index, mutated)
                        )

    def observed(self, files: dict[str, str]) -> dict[str, dict[str, str]]:
        """What each verifier observed for `files` (text by file name), by verifier name."""
        self.assertTrue(files, f"no fixture under {FIXTURES} expects ACCEPT")
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in files.items():
                (Path(tmp) / name).write_bytes(text.encode("utf-8"))
            runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in COMMANDS.items()
            }
        verdicts = {}
        for verifier, run in runs.items():
            stdout = run.stdout.decode("utf-8")
            stderr = run.stderr.decode("utf-8", "replace")
            verdicts[verifier] = observed_verdicts(stdout)
            with self.subTest(verifier=verifier):
                self.assertIsNone(UNCAUGHT_RE.search(stdout + "\n" + stderr), f"uncaught error\n{stderr[-2000:]}")
                self.assertEqual(stderr, "")
                self.assertEqual(sorted(verdicts[verifier]), sorted(files), "not every file was reported")
        return verdicts

    def test_there_is_a_fixture_to_change_and_a_copy_for_every_mutation(self) -> None:
        self.assertTrue(self.originals, f"no fixture under {FIXTURES} expects ACCEPT")
        for mutation in MUTATIONS:
            with self.subTest(mutation=mutation):
                self.assertTrue(
                    [name for name, copy in self.copies.items() if copy.mutation == mutation],
                    "no valid fixture has a signature this mutation changes",
                )
        # The insertions change any signature, so no signature is left out.
        for name, text in self.originals.items():
            with self.subTest(fixture=name):
                changed = {copy.index for copy in self.copies.values() if copy.original == name}
                self.assertTrue(changed, "the fixture carries no signature to change")
                self.assertEqual(changed, set(range(len(signatures(json.loads(text))))))

    def test_each_copy_changes_the_encoding_of_one_signature_and_nothing_else(self) -> None:
        self.assertTrue(self.copies, "there is no mutated copy")
        for name, copy in self.copies.items():
            with self.subTest(copy=name):
                original_text = self.originals[copy.original]
                before = signatures(json.loads(original_text))[copy.index]
                after = signatures(json.loads(copy.text))[copy.index]
                self.assertNotEqual(after, before)
                self.assertEqual(lenient_decode(after), lenient_decode(before), "the signature bytes differ")
                # With the canonical signature put back, the copy is the fixture file again.
                self.assertEqual(with_signature(copy.text, copy.index, before), original_text)

    def test_both_verifiers_accept_the_unchanged_fixtures(self) -> None:
        for verifier, verdicts in self.observed(self.originals).items():
            for name in self.originals:
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(verdicts.get(name, "(not reported)"), "ACCEPT")

    def test_both_verifiers_reject_every_mutated_copy(self) -> None:
        verdicts = self.observed({name: copy.text for name, copy in self.copies.items()})
        for verifier in COMMANDS:
            for name, copy in self.copies.items():
                with self.subTest(verifier=verifier, fixture=copy.original, copy=name):
                    observed = verdicts[verifier].get(name, "(not reported)")
                    self.assertTrue(
                        observed.startswith(f"REJECT[{self.category}: "),
                        f"expected a reject with {self.category}, observed: {observed}",
                    )


if __name__ == "__main__":
    unittest.main()
