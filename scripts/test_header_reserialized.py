#!/usr/bin/env python3
"""Tests that both reference verifiers reject every valid fixture once a protected header is re-serialized.

An AAP token's canonical form is its JWS serialization (AAP-SPEC §9): a
signature covers the protected header bytes the token carries, not the JSON
value they parse to. A verifier that decodes the protected header, serializes
the value again and verifies over its own bytes accepts bytes nobody signed.
fixtures/cgt-compact-header-reserialized.json pins this for one compact CGT,
and test_verifier_payload_reserialized.py covers the payload of every valid
fixture; these tests cover the protected header of every valid fixture. For
each file in fixtures/ that expects ACCEPT they write copies with one protected
header changed, the first segment of a compact `token` or the `protected` of
one entry of a `tokenGeneral` (each entry in turn, so both of a hybrid token),
to different bytes of the same JSON value,

  - spaced: a space after each "," and each ":", members in the same order;
  - indented: indented by two spaces, members in the same order;
  - reversed: no whitespace, members in the reverse order (a header with fewer
    than two members has no such copy);

run each verifier over the copies, and check that it observes a reject for
every one, with the reject category fixtures/cgt-compact-header-reserialized.json
pins, that it prints no stack trace or uncaught exception, and that the two
verifiers observe the same. Each changed header is unpadded base64url again,
and only that header changes: the payload, the signatures and the rest of the
file keep their bytes, `expected` included, so the verifiers report each copy
as a FAIL; what is read here is the verdict they observed. An unchanged copy of
each fixture goes through the same run and must be accepted, so a reject comes
from the header bytes alone.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, and when there is no fixture to change or
no copy for one of the re-serializations.

Usage:
    python3 scripts/test_header_reserialized.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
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
HEADER_RESERIALIZED_FIXTURE = FIXTURES / "cgt-compact-header-reserialized.json"


def serialized(members: list, **how) -> bytes:
    """The JSON object with `members` (name and value pairs, in that order) as UTF-8 bytes."""
    return json.dumps(dict(members), ensure_ascii=False, **how).encode("utf-8")


# Ways to write a protected header's JSON value in other bytes, by the name a
# copy carries: from the header's members in the order the token has them to
# the bytes that replace the header. One that returns None does not apply.
RESERIALIZATIONS = {
    "spaced": lambda members: serialized(members, separators=(", ", ": ")),
    "indented": lambda members: serialized(members, indent=2),
    "reversed": lambda members: serialized(members[::-1], separators=(",", ":")) if len(members) >= 2 else None,
}
# The re-serializations that add whitespace only and keep the member order.
WHITESPACE_ONLY = {"spaced", "indented"}
# The token kinds, and the token forms and signature suites (a `general` token
# with both suites is a hybrid one), the accept fixtures must cover.
TOKEN_KINDS = {"ait", "cgt", "da", "bac"}
FORMS = {
    ("compact", ("EdDSA",)),
    ("compact", ("ML-DSA-65",)),
    ("general", ("EdDSA",)),
    ("general", ("EdDSA", "ML-DSA-65")),
}


class Copy(NamedTuple):
    original: str  # the file name of the fixture it is made from
    index: int  # which of the token's protected headers is changed
    reserialization: str
    text: str


def decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def members(raw: bytes) -> list:
    """The members of the JSON object `raw` holds, as name and value pairs in the order written."""
    return json.loads(raw, object_pairs_hook=list)


def headers(fixture: dict) -> list[str]:
    """The protected header segments of the token the fixture has a verifier judge."""
    if fixture["tokenForm"] == "general":
        return [entry["protected"] for entry in fixture["tokenGeneral"]["signatures"]]
    return [fixture["token"].split(".")[0]]


def form(fixture: dict) -> tuple[str, tuple[str, ...]]:
    """The fixture's token form, and the algs its protected headers name."""
    return fixture["tokenForm"], tuple(sorted({json.loads(decode(header))["alg"] for header in headers(fixture)}))


def with_header(text: str, index: int, header: str) -> str:
    """The fixture file `text` with `header` as its token's protected header `index` and every other byte kept."""
    fixture = json.loads(text)
    if fixture["tokenForm"] == "general":
        old, new = headers(fixture)[index], header
    else:
        _, payload, signature = fixture["token"].split(".")
        old, new = fixture["token"], f"{header}.{payload}.{signature}"
    if text.count(json.dumps(old)) != 1:
        raise ValueError(f"{fixture['name']}: the value to replace is not in the file exactly once")
    return text.replace(json.dumps(old), json.dumps(new))


class ReserializedHeaderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.category = json.loads(HEADER_RESERIALIZED_FIXTURE.read_text(encoding="utf-8"))["expected"][
            "rejectCategory"
        ]
        # The text of each fixture that expects ACCEPT, by file name.
        cls.originals: dict[str, str] = {}
        # The re-serialized copies, by file name.
        cls.copies: dict[str, Copy] = {}
        for path in sorted(FIXTURES.glob("*.json")):
            text = path.read_bytes().decode("utf-8")
            fixture = json.loads(text)
            if fixture["expected"]["verifyResult"].upper() != "ACCEPT":
                continue
            cls.originals[path.name] = text
            for index, header in enumerate(headers(fixture)):
                for name, reserialize in RESERIALIZATIONS.items():
                    raw = reserialize(members(decode(header)))
                    if raw is not None:
                        cls.copies[f"{path.stem}.header-{index}.{name}.json"] = Copy(
                            path.name, index, name, with_header(text, index, encode(raw))
                        )

    def test_the_accept_fixtures_cover_every_token_kind_and_the_compact_general_and_hybrid_forms(self) -> None:
        self.assertGreater(len(self.originals), 0, f"no fixture under {FIXTURES} expects ACCEPT")
        fixtures = [json.loads(text) for text in self.originals.values()]
        self.assertLessEqual(TOKEN_KINDS, {fixture["fixtureType"] for fixture in fixtures})
        self.assertLessEqual(FORMS, {form(fixture) for fixture in fixtures})

    def test_every_header_of_every_accept_fixture_has_a_copy_for_each_reserialization(self) -> None:
        self.assertTrue(self.originals, f"no fixture under {FIXTURES} expects ACCEPT")
        self.assertLessEqual({"reversed"} | WHITESPACE_ONLY, set(RESERIALIZATIONS))
        for name, text in self.originals.items():
            before = headers(json.loads(text))
            self.assertTrue(before, f"{name}: the fixture carries no protected header to change")
            for index, header in enumerate(before):
                made = {
                    copy.reserialization
                    for copy in self.copies.values()
                    if (copy.original, copy.index) == (name, index)
                }
                with self.subTest(fixture=name, header=index):
                    # A protected header names at least its alg and its kid, so
                    # there is an order to reverse and no re-serialization is left out.
                    self.assertGreaterEqual(len(members(decode(header))), 2)
                    self.assertEqual(made, set(RESERIALIZATIONS))

    def test_each_copy_changes_the_bytes_of_one_header_and_nothing_else(self) -> None:
        self.assertTrue(self.copies, "there is no re-serialized copy")
        for name, copy in self.copies.items():
            with self.subTest(copy=name):
                original_text = self.originals[copy.original]
                before = headers(json.loads(original_text))
                after = headers(json.loads(copy.text))
                raw, changed = decode(before[copy.index]), decode(after[copy.index])
                self.assertNotEqual(changed, raw, "the header bytes are the signed ones")
                self.assertNotEqual(after[copy.index], before[copy.index])
                self.assertEqual(json.loads(changed), json.loads(raw), "the header is another JSON value")
                if copy.reserialization in WHITESPACE_ONLY:
                    self.assertEqual(members(changed), members(raw), "the member order changed")
                    self.assertGreater(len(changed), len(raw))
                    self.assertEqual(bytes(byte for byte in changed if byte not in b" \n"), raw)
                else:
                    self.assertEqual(members(changed), members(raw)[::-1], "the member order is not reversed")
                    self.assertEqual(len(changed), len(raw), "more than the member order changed")
                # Both are canonical base64url, so the encoding is not a second defect.
                self.assertEqual(encode(raw), before[copy.index])
                self.assertEqual(encode(changed), after[copy.index])
                # With the signed header put back, the copy is the fixture file again.
                self.assertEqual(with_header(copy.text, copy.index, before[copy.index]), original_text)

    def test_both_verifiers_reject_every_reserialized_copy_and_accept_the_unchanged_fixtures(self) -> None:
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
            for name in self.originals:
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(verdicts[verifier].get(name, "(not reported)"), "ACCEPT")
            for name, copy in self.copies.items():
                with self.subTest(verifier=verifier, fixture=copy.original, copy=name):
                    observed = verdicts[verifier].get(name, "(not reported)")
                    self.assertNotEqual(observed, "ACCEPT", "a header nobody signed was accepted")
                    self.assertTrue(
                        observed.startswith(f"REJECT[{self.category}: "),
                        f"expected a reject with {self.category}, observed: {observed}",
                    )
        for name, copy in self.copies.items():
            with self.subTest(fixture=copy.original, copy=name):
                self.assertEqual(
                    verdicts["node"].get(name), verdicts["python"].get(name), "the two verifiers differ"
                )


if __name__ == "__main__":
    unittest.main()
