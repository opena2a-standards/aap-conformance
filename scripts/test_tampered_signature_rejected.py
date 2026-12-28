#!/usr/bin/env python3
"""Tests that both reference verifiers reject every valid fixture once a signature in it is altered.

The fixture set pins a bad signature in one compact token per token type, and in
CGT tokens of the general form. These tests hold the same for every valid token
the set carries, whatever its type, form and suite: for each file in fixtures/
that expects ACCEPT they write altered copies to a temporary folder,

  - one for a compact `token`, with the first character of its signature segment
    replaced by a different base64url character;
  - one per entry of the `signatures` of a `tokenGeneral`, with that one entry's
    signature altered the same way,

run each verifier over that folder, and check that it observes a reject for
every copy, with the reject category fixtures/cgt-compact-bad-signature.json
pins. Nothing else in a copy changes, `expected` included, so the verifiers
report each copy as a FAIL; what is read here is the verdict they observed.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_tampered_signature_rejected.py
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

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
BAD_SIGNATURE_FIXTURE = FIXTURES / "cgt-compact-bad-signature.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}

ENTRY_RE = re.compile(r"(?:PASS|FAIL)  (.+\.json)  [\[(]")
OBSERVED_PREFIX = "       observed: "


def altered(signature: str) -> str:
    """`signature` with its first character replaced by a different base64url character."""
    return ("A" if signature[0] != "A" else "B") + signature[1:]


def altered_copies(name: str, text: str) -> dict[str, str]:
    """The altered copies of the fixture file `name` holding `text`, by the file name to give each.

    The replacement is made in the text, not by writing the parsed JSON out
    again, so that every other byte of the file is kept.
    """
    fixture = json.loads(text)
    stem = name.removesuffix(".json")
    replacements: dict[str, tuple[str, str]] = {}
    if "token" in fixture:
        header, payload, signature = fixture["token"].split(".")
        replacements[f"{stem}.token.json"] = (
            fixture["token"],
            f"{header}.{payload}.{altered(signature)}",
        )
    if "tokenGeneral" in fixture:
        for index, entry in enumerate(fixture["tokenGeneral"]["signatures"]):
            replacements[f"{stem}.signatures-{index}.json"] = (entry["signature"], altered(entry["signature"]))
    copies = {}
    for copy_name, (old, new) in replacements.items():
        if text.count(f'"{old}"') != 1:
            raise ValueError(f"{name}: the value to alter for {copy_name} is not in the file exactly once")
        copies[copy_name] = text.replace(f'"{old}"', f'"{new}"')
    return copies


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


class TamperedSignatureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.category = json.loads(BAD_SIGNATURE_FIXTURE.read_text(encoding="utf-8"))["expected"]["rejectCategory"]
        # The altered copies of each fixture that expects ACCEPT, by fixture name.
        cls.copies: dict[str, dict[str, str]] = {}
        for path in sorted(FIXTURES.glob("*.json")):
            text = path.read_bytes().decode("utf-8")
            if json.loads(text)["expected"]["verifyResult"].upper() == "ACCEPT":
                cls.copies[path.name] = altered_copies(path.name, text)

    def test_every_accept_fixture_has_an_altered_copy(self) -> None:
        self.assertTrue(self.copies, f"no fixture under {FIXTURES} expects ACCEPT")
        for name, copies in self.copies.items():
            with self.subTest(fixture=name):
                self.assertTrue(copies, "the fixture carries no signature to alter")

    def test_both_verifiers_reject_every_altered_copy(self) -> None:
        copies = {name: text for group in self.copies.values() for name, text in group.items()}
        self.assertTrue(copies, f"no fixture under {FIXTURES} expects ACCEPT")
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in copies.items():
                (Path(tmp) / name).write_bytes(text.encode("utf-8"))
            runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in COMMANDS.items()
            }
        for verifier, run in runs.items():
            verdicts = observed_verdicts(run.stdout.decode("utf-8"))
            with self.subTest(verifier=verifier):
                stderr = run.stderr.decode("utf-8", "replace")
                self.assertEqual(sorted(verdicts), sorted(copies), f"not every copy was reported\n{stderr[-2000:]}")
            for name in copies:
                with self.subTest(verifier=verifier, copy=name):
                    observed = verdicts.get(name, "(not reported)")
                    self.assertTrue(
                        observed.startswith(f"REJECT[{self.category}: "),
                        f"expected a reject with {self.category}, observed: {observed}",
                    )


if __name__ == "__main__":
    unittest.main()
