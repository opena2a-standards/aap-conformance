#!/usr/bin/env python3
"""Tests that both reference verifiers reject every valid fixture once its payload is re-serialized.

An AAP token's canonical form is its JWS serialization (AAP-SPEC §9): a
signature covers the payload bytes the token carries, not the JSON value they
parse to. A verifier that decodes the payload, serializes the value again and
verifies over its own bytes accepts bytes nobody signed. For each file in
fixtures/ that expects ACCEPT these tests write copies whose payload segment
holds different bytes of the same JSON value,

  - the payload bytes with a space appended;
  - the value written again, indented, with its members in the same order;

run each verifier over the copies, and check that it observes a reject for
every one, with the reject category fixtures/cgt-compact-bad-signature.json
pins, and that the two verifiers observe the same. Only the payload segment of
`token`, or the `payload` of `tokenGeneral`, changes: the protected headers,
the signatures and the rest of the file keep their bytes, `expected` included,
so the verifiers report each copy as a FAIL; what is read here is the verdict
they observed. An unchanged copy of each fixture goes through the same run and
must be accepted, so a reject comes from the payload bytes alone.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_verifier_payload_reserialized.py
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

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
BAD_SIGNATURE_FIXTURE = FIXTURES / "cgt-compact-bad-signature.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}

ENTRY_RE = re.compile(r"(?:PASS|FAIL)  (.+\.json)  [\[(]")
OBSERVED_PREFIX = "       observed: "

# Ways to write a payload's JSON value in other bytes, by the name a copy carries.
RESERIALIZATIONS = {
    "trailing-space": lambda payload: payload + b" ",
    "indented": lambda payload: json.dumps(json.loads(payload), indent=2, ensure_ascii=False).encode("utf-8"),
}
# The token forms and signature suites the accept fixtures must cover.
KINDS = {
    ("compact", ("EdDSA",)),
    ("compact", ("ML-DSA-65",)),
    ("general", ("EdDSA",)),
    ("general", ("EdDSA", "ML-DSA-65")),
}


def b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def payload_segment(fixture: dict) -> str:
    """The payload segment of the token the fixture has a verifier judge."""
    if fixture["tokenForm"] == "general":
        return fixture["tokenGeneral"]["payload"]
    return fixture["token"].split(".")[1]


def kind(fixture: dict) -> tuple[str, tuple[str, ...]]:
    """The fixture's token form, and the algs its protected headers name."""
    if fixture["tokenForm"] == "general":
        headers = [entry["protected"] for entry in fixture["tokenGeneral"]["signatures"]]
    else:
        headers = [fixture["token"].split(".")[0]]
    return fixture["tokenForm"], tuple(sorted({json.loads(b64url_decode(h))["alg"] for h in headers}))


def with_payload(text: str, payload: bytes) -> str:
    """The fixture file `text` with `payload` as its token's payload and every other byte kept."""
    fixture = json.loads(text)
    segment = b64url_encode(payload)
    if fixture["tokenForm"] == "general":
        old, new = fixture["tokenGeneral"]["payload"], segment
    else:
        header, _, signature = fixture["token"].split(".")
        old, new = fixture["token"], f"{header}.{segment}.{signature}"
    if text.count(f'"{old}"') != 1:
        raise ValueError(f"{fixture['name']}: the value to replace is not in the file exactly once")
    return text.replace(f'"{old}"', f'"{new}"')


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


class ReserializedPayloadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.category = json.loads(BAD_SIGNATURE_FIXTURE.read_text(encoding="utf-8"))["expected"]["rejectCategory"]
        # The text of each fixture that expects ACCEPT, by file name.
        cls.originals: dict[str, str] = {}
        # The re-serialized copies, by file name, with the original's file name.
        cls.copies: dict[str, tuple[str, str]] = {}
        for path in sorted(FIXTURES.glob("*.json")):
            text = path.read_bytes().decode("utf-8")
            fixture = json.loads(text)
            if fixture["expected"]["verifyResult"].upper() != "ACCEPT":
                continue
            cls.originals[path.name] = text
            payload = b64url_decode(payload_segment(fixture))
            for how, reserialize in RESERIALIZATIONS.items():
                cls.copies[f"{path.stem}.{how}.json"] = (path.name, with_payload(text, reserialize(payload)))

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
            verdicts[verifier] = observed_verdicts(run.stdout.decode("utf-8"))
            stderr = run.stderr.decode("utf-8", "replace")
            self.assertEqual(
                sorted(verdicts[verifier]), sorted(files), f"{verifier}: not every file was reported\n{stderr[-2000:]}"
            )
        return verdicts

    def test_the_accept_fixtures_cover_the_compact_general_and_hybrid_forms(self) -> None:
        self.assertLessEqual(KINDS, {kind(json.loads(text)) for text in self.originals.values()})

    def test_each_copy_changes_the_payload_bytes_and_nothing_else(self) -> None:
        self.assertEqual(len(self.copies), len(self.originals) * len(RESERIALIZATIONS))
        for name, (original_name, text) in self.copies.items():
            with self.subTest(copy=name):
                original_text = self.originals[original_name]
                before = b64url_decode(payload_segment(json.loads(original_text)))
                segment = payload_segment(json.loads(text))
                after = b64url_decode(segment)
                self.assertNotEqual(after, before, "the payload bytes are the signed ones")
                self.assertEqual(json.loads(after), json.loads(before), "the payload is another JSON value")
                self.assertNotIn("=", segment)
                # With the signed payload put back, the copy is the fixture file again.
                self.assertEqual(with_payload(text, before), original_text)

    def test_both_verifiers_accept_the_unchanged_fixtures(self) -> None:
        for verifier, verdicts in self.observed(self.originals).items():
            for name, observed in verdicts.items():
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(observed, "ACCEPT")

    def test_both_verifiers_reject_every_reserialized_copy_and_agree(self) -> None:
        verdicts = self.observed({name: text for name, (_, text) in self.copies.items()})
        for name in self.copies:
            for verifier in COMMANDS:
                with self.subTest(verifier=verifier, copy=name):
                    observed = verdicts[verifier][name]
                    self.assertTrue(
                        observed.startswith(f"REJECT[{self.category}: "),
                        f"expected a reject with {self.category}, observed: {observed}",
                    )
            with self.subTest(copy=name):
                self.assertEqual(verdicts["node"][name], verdicts["python"][name], "the two verifiers differ")


if __name__ == "__main__":
    unittest.main()
