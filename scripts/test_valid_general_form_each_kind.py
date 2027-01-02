#!/usr/bin/env python3
"""Tests that both reference verifiers accept a valid token of each kind in JWS General JSON form.

The committed fixtures show a valid JWS General JSON token (AAP-SPEC §9.4) for
the CGT kind only. The valid AIT, DA and BAC are compact. A compact token
cannot be carried over with its signature: its protected header holds `typ`, a
general-form header is exactly {alg, kid}, and the header is signed
(test_compact_to_general_form.py holds that such a copy is rejected). These
tests sign the claim set of every valid compact token again, over a
general-form header, and hold both verifiers to an ACCEPT.

A source is a file in fixtures/ that expects ACCEPT and carries `token`, a
compact token whose header names the alg EdDSA. For every source a copy is
written into a temporary folder under the fixture's file name. In the copy

  - `tokenForm` is "general";
  - `token` gives way to a `tokenGeneral` container: `payload` is the payload
    segment of the compact token, unchanged, and `signatures` holds one entry;
  - the entry's `protected` header is exactly `alg` and `kid`, with the values
    the compact header has, written as the committed general fixtures write
    theirs, and its `signature` is made over `protected`.`payload` with the
    published test key of that `kid` (vectors/test-keys.json);
  - every other member is as committed: the verifier state, the delegator's
    token (which stays compact, the form a verifier reads it in), the
    presenter's proof, the number of presentations and `expected`.

The change is made to the committed text, not to parsed data, so that no number
literal is rewritten; the helpers that do so, and those that read what a
verifier prints, are test_compact_to_general_form.py's.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are each run once over the folder. The tests check
that:

  - every file that expects ACCEPT is a source with a copy, or is left out for
    one of two reasons: it is in general form already, or its compact header
    names the alg ML-DSA-65 (test_every_accepted_fixture_has_a_copy_or_a_reason);
  - every token kind (ait, cgt, da, bac) has a copy (test_every_kind_has_a_copy);
  - the key file holds a key for every `kid`, the one the fixture's verifier
    state lists (test_every_kid_has_its_published_key);
  - a copy is its fixture with the token alone changed, as described above, and
    its signature verifies (test_every_copy_is_its_fixture_signed_in_general_form);
  - both verifiers observe ACCEPT for every copy and exit 0
    (test_both_verifiers_accept_every_copy);
  - the Node entry and the Python entry of every copy are the same
    (test_node_and_python_print_the_same_entry_for_every_copy).

The control: the same copies with one byte of the signature changed, in a
second folder. Both verifiers reject every one with BAD_SIGNATURE
(test_control_a_changed_signature_byte_is_a_bad_signature), so the ACCEPT of a
copy comes from its signature, not from a path that skips it.

The compact fixtures signed with ML-DSA-65 are left out by their `alg`, not by
their name. A general-form token that declares an ML-DSA-65 entry must carry an
Ed25519 entry as well (§9.4), so such a signature alone is incomplete;
fixtures/cgt-hybrid-general-valid.json shows the whole form.

Every file the tests write is in a temporary folder; fixtures/ and the key file
are only read. No key and no signature is printed: a check over one fails with
a message that names the fixture, not the value.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them, and when there is no fixture to copy.

Usage:
    python3 scripts/test_valid_general_form_each_kind.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import test_compact_to_general_form as carried  # noqa: E402

FIXTURES = REPO_ROOT / "fixtures"
TEST_KEYS = REPO_ROOT / "vectors" / "test-keys.json"
COMMANDS = carried.COMMANDS

# The token kinds: the values of `fixtureType`. Each must have a copy.
KINDS = ("ait", "cgt", "da", "bac")
# The alg of a source, and the alg whose compact fixtures are left out.
SIGNED_ALG = "EdDSA"
LEFT_OUT_ALG = "ML-DSA-65"
# The committed fixture that shows a general-form token with an ML-DSA-65 entry whole.
HYBRID_VALID = "cgt-hybrid-general-valid.json"
# The committed general fixture whose first protected header a copy's is written as.
GENERAL_VALID = "cgt-general-valid.json"
# The two folders the verifiers are run over.
COPIES = "copies"
CONTROL = "control"
# The control changes this byte of the signature, by this bit.
CONTROL_BYTE = 0
CONTROL_BIT = 0x01
CONTROL_CATEGORY = "BAD_SIGNATURE"
ED25519_SIGNATURE_BYTES = 64
# The member of a key file entry that holds the seed of an Ed25519 key.
ED25519_SEED = "ed25519SeedHex"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def verdict_pinned(fixture: Any) -> Any:
    """What `fixture` expects of a verifier: expected.verifyResult."""
    expected = fixture.get("expected") if isinstance(fixture, dict) else None
    return expected.get("verifyResult") if isinstance(expected, dict) else None


def compact_header(fixture: Any) -> dict[str, Any] | None:
    """The protected header of the compact token `fixture` carries, or None when it carries none."""
    segments = carried.compact_segments(fixture)
    if segments is None:
        return None
    header = json.loads(b64url_decode(segments[0]).decode("utf-8"), object_pairs_hook=carried.unique_members)
    if not isinstance(header, dict):
        raise ValueError("the protected header of the token is not an object")
    return header


def is_source(fixture: Any) -> bool:
    """Whether `fixture` expects ACCEPT and carries a compact token signed with EdDSA.

    Told by what the file holds, its verdict and the alg of its header, and not
    by what it is named.
    """
    if verdict_pinned(fixture) != "ACCEPT":
        return False
    header = compact_header(fixture)
    return header is not None and header.get("alg") == SIGNED_ALG


def uncovered_kinds(kinds_with_a_copy: Any) -> list[str]:
    """The token kinds of KINDS that are not among `kinds_with_a_copy`."""
    covered = set(kinds_with_a_copy)
    return [kind for kind in KINDS if kind not in covered]


def signing_keys(text: str) -> dict[str, Ed25519PrivateKey]:
    """The Ed25519 private key of each `kid` that has one in the key file `text` (vectors/test-keys.json).

    An entry of another suite (the ML-DSA-65 key) has no Ed25519 seed and gives
    no key here: nothing is signed with EdDSA under its `kid`.
    """
    entries = json.loads(text)["keys"]
    kids = [entry["kid"] for entry in entries]
    if len(set(kids)) != len(kids):
        raise ValueError(f"the key file holds more than one key for a kid: {kids}")
    return {
        entry["kid"]: Ed25519PrivateKey.from_private_bytes(bytes.fromhex(entry[ED25519_SEED]))
        for entry in entries
        if ED25519_SEED in entry
    }


def key_of(kid: Any, keys: dict[str, Ed25519PrivateKey]) -> Ed25519PrivateKey:
    """The key of `kid`; a `kid` the key file does not hold is an error."""
    if not isinstance(kid, str) or kid not in keys:
        raise LookupError(f"the key file holds no key for kid {json.dumps(kid)}")
    return keys[kid]


def general_header(header: dict[str, Any]) -> str:
    """The general-form protected header for the compact `header`: exactly its `alg` and `kid`, encoded."""
    text = json.dumps({"alg": header["alg"], "kid": header["kid"]}, separators=(",", ":"), ensure_ascii=False)
    return b64url(text.encode("utf-8"))


def signed_container(fixture: Any, keys: dict[str, Ed25519PrivateKey]) -> dict[str, Any]:
    """The JWS General JSON container for the claim set of the compact token of `fixture`.

    It holds the payload segment as it is and one signature entry, signed over
    a header of `alg` and `kid` with the key of that `kid`.
    """
    header = compact_header(fixture)
    if header is None:
        raise ValueError("the file carries no token of three segments")
    if header.get("alg") != SIGNED_ALG:
        raise ValueError(f"the token is signed with {json.dumps(header.get('alg'))}, not with {SIGNED_ALG}")
    key = key_of(header.get("kid"), keys)
    payload = carried.compact_segments(fixture)[1]
    protected = general_header(header)
    signature = key.sign(f"{protected}.{payload}".encode("ascii"))
    return {"payload": payload, "signatures": [{"protected": protected, "signature": b64url(signature)}]}


def signed_in_general_form(text: str, keys: dict[str, Ed25519PrivateKey]) -> str:
    """The fixture file `text` with its token signed again in a `tokenGeneral` container.

    The text is taken to be laid out as scripts/generate-fixtures.mjs writes
    it: indented by two spaces, `token` its last member, with a final newline.
    `tokenForm` is set to "general". No other byte changes.
    """
    fixture = json.loads(text)
    container = signed_container(fixture, keys)
    member = carried.TOKEN_MEMBER_RE.search(text)
    if member is None or json.loads(member[1]) != fixture["token"]:
        raise ValueError("the file does not end with its token member and the closing brace of its object")
    written = json.dumps(container, indent=2).replace("\n", "\n  ")
    text = f'{text[: member.start()]}\n  "tokenGeneral": {written}\n}}\n'
    text, count = carried.FORM_MEMBER_RE.subn(lambda form: form[1] + json.dumps(carried.GENERAL_FORM), text)
    if count != 1:
        raise ValueError(f"the file has {count} top-level tokenForm members, not one")
    return text


def with_signature_byte_changed(text: str) -> str:
    """The copy `text` with one byte of its one signature changed, and no other byte of the file."""
    entries = json.loads(text)["tokenGeneral"]["signatures"]
    if len(entries) != 1:
        raise ValueError(f"the copy holds {len(entries)} signature entries, not one")
    raw = bytearray(b64url_decode(entries[0]["signature"]))
    raw[CONTROL_BYTE] ^= CONTROL_BIT
    member = f'"signature": {json.dumps(entries[0]["signature"])}'
    if text.count(member) != 1:
        raise ValueError("the copy does not write its signature member once")
    return text.replace(member, f'"signature": {json.dumps(b64url(bytes(raw)))}')


def listed_public_key(fixture: Any, kid: str) -> str | None:
    """The `x` of the Ed25519 key the verifier state of `fixture` lists for `kid`, or None when it lists none."""
    listed = [entry["publicJwk"]["x"] for entry in fixture["verifierState"]["keys"] if entry["kid"] == kid]
    return listed[0] if len(listed) == 1 else None


class ValidGeneralFormEachKindTest(unittest.TestCase):
    committed: dict[str, str]
    data: dict[str, Any]
    keys: dict[str, Ed25519PrivateKey]
    texts: dict[str, dict[str, str]]
    folders: dict[str, Path]
    runs: dict[tuple[str, str], subprocess.CompletedProcess[str]]
    printed: dict[tuple[str, str], list[tuple[str, carried.Entry]]]

    @classmethod
    def setUpClass(cls) -> None:
        # Bytes, decoded and encoded here: text mode could rewrite a line ending.
        cls.committed = {path.name: path.read_bytes().decode("utf-8") for path in sorted(FIXTURES.glob("*.json"))}
        cls.data = {name: json.loads(text) for name, text in cls.committed.items()}
        cls.key_file = TEST_KEYS.read_bytes()
        cls.keys = signing_keys(cls.key_file.decode("utf-8"))

        tmp = tempfile.TemporaryDirectory(prefix="aap-valid-general-form-each-kind-")
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        cls.folders = {COPIES: root / COPIES, CONTROL: root / CONTROL}
        for folder in cls.folders.values():
            folder.mkdir()

        cls.texts = {COPIES: {}, CONTROL: {}}
        for name, text in cls.committed.items():
            if not is_source(cls.data[name]):
                continue
            try:
                copy = signed_in_general_form(text, cls.keys)
                control = with_signature_byte_changed(copy)
            except (LookupError, ValueError) as exc:
                raise AssertionError(f"fixtures/{name}: {exc}") from exc
            cls.texts[COPIES][name] = copy
            cls.texts[CONTROL][name] = control
            for folder, written in ((COPIES, copy), (CONTROL, control)):
                (cls.folders[folder] / name).write_bytes(written.encode("utf-8"))

        cls.runs = {}
        cls.printed = {}
        if cls.texts[COPIES]:
            pairs = [(folder, verifier) for folder in cls.folders for verifier in COMMANDS]
            with ThreadPoolExecutor(max_workers=carried.WORKERS) as pool:
                pending = {
                    pair: pool.submit(carried.run_verifier, pair[1], cls.folders[pair[0]]) for pair in pairs
                }
            cls.runs = {pair: future.result() for pair, future in pending.items()}
            cls.printed = {pair: carried.entries(run.stdout) for pair, run in cls.runs.items()}

    def setUp(self) -> None:
        # Every test is over the copies: with none, it would hold nothing.
        self.copies = self.texts[COPIES]
        self.assertNotEqual(
            self.copies, {}, f"{FIXTURES} holds no valid fixture with a compact token signed with {SIGNED_ALG}"
        )
        self.assertEqual(len(self.runs), len(self.folders) * len(COMMANDS))

    def entry_of(self, folder: str, verifier: str, name: str) -> carried.Entry:
        """The one entry `verifier` prints for the file `name` of `folder`."""
        run = self.runs[folder, verifier]
        found = [entry for printed_name, entry in self.printed[folder, verifier] if printed_name == name]
        self.assertEqual(
            len(found),
            1,
            f"the {verifier} verifier prints {len(found)} entries for {folder}/{name}\n{carried.report(run)}",
        )
        self.assertIsNotNone(
            carried.observed_verdict(found[0]),
            f"the {verifier} verifier observes no verdict for {folder}/{name}: {found[0]}\n{carried.report(run)}",
        )
        return found[0]

    def protected_header(self, name: str) -> dict[str, Any]:
        """The header the one signature entry of the copy `name` is signed over."""
        entry = json.loads(self.copies[name])["tokenGeneral"]["signatures"][0]
        return json.loads(b64url_decode(entry["protected"]).decode("utf-8"))

    def test_every_accepted_fixture_has_a_copy_or_a_reason(self) -> None:
        general_already, left_out_for_alg = [], []
        for name, fixture in self.data.items():
            with self.subTest(fixture=name):
                if verdict_pinned(fixture) != "ACCEPT":
                    self.assertNotIn(name, self.copies, "a fixture that does not expect ACCEPT has a copy")
                    continue
                if "tokenGeneral" in fixture:
                    self.assertNotIn("token", fixture, "the fixture carries both forms")
                    self.assertNotIn(name, self.copies)
                    general_already.append(name)
                    continue
                token = fixture.get("token")
                self.assertIsInstance(token, str, "a fixture that expects ACCEPT carries no token")
                segments = token.split(".")
                self.assertEqual(len(segments), 3, "a fixture that expects ACCEPT has no compact token")
                alg = json.loads(b64url_decode(segments[0]))["alg"]
                if alg == LEFT_OUT_ALG:
                    self.assertNotIn(name, self.copies, f"a token signed with {LEFT_OUT_ALG} has a copy")
                    left_out_for_alg.append(name)
                    continue
                self.assertEqual(alg, SIGNED_ALG, "a valid compact token of an alg these tests do not sign")
                self.assertIn(name, self.copies, "a valid compact token signed with EdDSA was left out")
        self.assertEqual(
            len(self.copies) + len(general_already) + len(left_out_for_alg),
            sum(verdict_pinned(fixture) == "ACCEPT" for fixture in self.data.values()),
        )
        # The form the ML-DSA-65 fixtures are left out for is shown whole by a committed fixture.
        self.assertNotEqual(left_out_for_alg, [], f"no compact fixture is signed with {LEFT_OUT_ALG}")
        self.assertIn(HYBRID_VALID, general_already)
        hybrid = self.data[HYBRID_VALID]["tokenGeneral"]["signatures"]
        self.assertEqual(
            sorted(json.loads(b64url_decode(entry["protected"]))["alg"] for entry in hybrid),
            sorted([SIGNED_ALG, LEFT_OUT_ALG]),
        )
        # Each folder holds one file for every source, and nothing else.
        for folder, path in self.folders.items():
            with self.subTest(folder=folder):
                self.assertEqual(sorted(item.name for item in path.iterdir()), sorted(self.copies))
                written = {name: text.encode("utf-8") for name, text in self.texts[folder].items()}
                self.assertTrue(
                    all((path / name).read_bytes() == data for name, data in written.items()),
                    f"a file of the folder {folder} is not what was written to it",
                )
                self.assertNotIn(REPO_ROOT, path.parents, "a copy was written into the tree")
        # Each verifier prints one entry for every file of each folder.
        for (folder, verifier), run in self.runs.items():
            with self.subTest(folder=folder, verifier=verifier):
                self.assertEqual(
                    sorted(name for name, _ in self.printed[folder, verifier]),
                    sorted(self.copies),
                    f"the {verifier} verifier does not print one entry for every file\n{carried.report(run)}",
                )
                counts = [carried.SUMMARY_RE.match(line) for line in run.stdout.splitlines()]
                self.assertEqual(
                    [int(count[3]) for count in counts if count], [len(self.copies)], carried.report(run)
                )

    def test_every_kind_has_a_copy(self) -> None:
        kinds = {name: self.data[name]["fixtureType"] for name in self.copies}
        self.assertEqual(uncovered_kinds(kinds.values()), [], "a token kind has no valid copy in general form")
        # KINDS is every kind the fixture set holds, so that none is left unasked for.
        self.assertEqual(sorted({fixture["fixtureType"] for fixture in self.data.values()}), sorted(KINDS))
        self.assertEqual(sorted(set(kinds.values())), sorted(KINDS))
        for kind in KINDS:
            for folder, verifier in self.runs:
                with self.subTest(kind=kind, folder=folder, verifier=verifier):
                    found = [name for name, entry in self.printed[folder, verifier] if entry.kind == f"[{kind}]"]
                    self.assertEqual(found, [name for name in self.copies if kinds[name] == kind])
                    self.assertNotEqual(found, [])

    def test_every_kid_has_its_published_key(self) -> None:
        kids = set()
        for name in self.copies:
            with self.subTest(fixture=name):
                fixture = self.data[name]
                kid = compact_header(fixture)["kid"]
                kids.add(kid)
                self.assertIn(kid, self.keys, f"the key file holds no key for the kid of fixtures/{name}")
                self.assertIs(key_of(kid, self.keys), self.keys[kid])
                # The key signed with is the one the verifier is given for that kid.
                public = b64url(self.keys[kid].public_key().public_bytes_raw())
                self.assertEqual(public, listed_public_key(fixture, kid), "the verifier state lists another key")
        published = {entry["kid"]: entry["publicJwk"] for entry in json.loads(self.key_file)["keys"]}
        for kid in sorted(kids):
            with self.subTest(kid=kid):
                self.assertEqual(published[kid]["alg"], SIGNED_ALG)
                self.assertEqual(published[kid]["x"], b64url(self.keys[kid].public_key().public_bytes_raw()))
        self.assertEqual(TEST_KEYS.read_bytes(), self.key_file, "the key file changed while the tests ran")

    def test_every_copy_is_its_fixture_signed_in_general_form(self) -> None:
        general_valid = self.data[GENERAL_VALID]["tokenGeneral"]["signatures"][0]["protected"]
        as_committed = 0
        for name, text in self.copies.items():
            with self.subTest(fixture=name):
                fixture = self.data[name]
                header_segment, payload_segment, compact_signature = fixture["token"].split(".")
                header = json.loads(b64url_decode(header_segment))
                committed, copy = carried.literal_data(self.committed[name]), carried.literal_data(text)

                # Every member but the token and its form is as committed, number literals included.
                self.assertNotIn("token", copy)
                container = copy.pop("tokenGeneral")
                del committed["token"]
                self.assertEqual(committed.pop("tokenForm"), "compact")
                self.assertEqual(copy.pop("tokenForm"), carried.GENERAL_FORM)
                self.assertEqual(copy, committed, "a member other than the token and its form differs")
                self.assertEqual(list(copy), list(committed), "the members are not in the committed order")
                for member in ("verifierState", "expected"):
                    self.assertIn(member, copy)
                self.assertEqual(copy["expected"], {"verifyResult": "ACCEPT"})

                # The container: the payload segment unchanged and one signature entry.
                self.assertEqual(list(container), carried.CONTAINER_MEMBERS)
                self.assertEqual(container["payload"], payload_segment, "the payload segment was changed")
                self.assertEqual(len(container["signatures"]), 1)
                entry = container["signatures"][0]
                self.assertEqual(list(entry), carried.ENTRY_MEMBERS)

                # The protected header: exactly alg and kid, with the values of the compact header.
                self.assertEqual(carried.header_members(header_segment), ["alg", "typ", "kid"])
                self.assertEqual(carried.header_members(entry["protected"]), ["alg", "kid"])
                protected = b64url_decode(entry["protected"]).decode("utf-8")
                self.assertEqual(json.loads(protected), {"alg": header["alg"], "kid": header["kid"]})
                self.assertEqual(header["alg"], SIGNED_ALG)
                self.assertEqual(
                    protected, '{"alg":' + json.dumps(header["alg"]) + ',"kid":' + json.dumps(header["kid"]) + "}"
                )
                self.assertEqual(b64url(protected.encode("utf-8")), entry["protected"])
                if json.loads(b64url_decode(general_valid)) == json.loads(protected):
                    as_committed += 1
                    self.assertEqual(entry["protected"], general_valid, "not written as the committed header is")

                # The signature: made over that header and payload, under the key the verifier is given.
                signature = b64url_decode(entry["signature"])
                self.assertEqual(len(signature), ED25519_SIGNATURE_BYTES)
                self.assertTrue(b64url(signature) == entry["signature"], "the signature is not in its one encoding")
                self.assertTrue(
                    entry["signature"] != compact_signature, "the signature is the compact token's, over its header"
                )
                public = Ed25519PublicKey.from_public_bytes(b64url_decode(listed_public_key(fixture, header["kid"])))
                signing_input = f"{entry['protected']}.{container['payload']}".encode("ascii")
                try:
                    public.verify(signature, signing_input)
                except InvalidSignature:
                    self.fail("the signature does not verify over the general-form header and the payload")
                with self.assertRaises(InvalidSignature, msg="the signature verifies over the compact header too"):
                    public.verify(signature, f"{header_segment}.{payload_segment}".encode("ascii"))

                # The text: the container is written as a committed general fixture writes its own.
                written = json.dumps(json.loads(text)["tokenGeneral"], indent=2).replace("\n", "\n  ")
                self.assertTrue(
                    text.endswith(f'\n  "tokenGeneral": {written}\n}}\n'), "the container is not laid out as committed"
                )
        self.assertGreater(as_committed, 0, f"no copy has the key of the first entry of fixtures/{GENERAL_VALID}")
        committed_general = self.committed[GENERAL_VALID]
        written = json.dumps(self.data[GENERAL_VALID]["tokenGeneral"], indent=2).replace("\n", "\n  ")
        self.assertTrue(committed_general.endswith(f'\n  "tokenGeneral": {written}\n}}\n'))
        # The members the tests say are carried over are carried by some source.
        for member in ("delegation", "presentation"):
            with self.subTest(member=member):
                self.assertTrue(any(member in self.data[name] for name in self.copies))
        # The verifiers have run by now: fixtures/ is as it was read before them.
        self.assertEqual(
            {path.name: path.read_bytes().decode("utf-8") for path in sorted(FIXTURES.glob("*.json"))},
            self.committed,
            "fixtures/ changed while the tests ran",
        )

    def test_both_verifiers_accept_every_copy(self) -> None:
        for verifier in COMMANDS:
            run = self.runs[COPIES, verifier]
            with self.subTest(verifier=verifier, check="exit code"):
                self.assertEqual(run.returncode, 0, carried.report(run))
            with self.subTest(verifier=verifier, check="summary"):
                self.assertIn(
                    f"summary: {len(self.copies)} pass, 0 fail ({len(self.copies)} fixtures)",
                    run.stdout.splitlines(),
                    carried.report(run),
                )
            for name in self.copies:
                with self.subTest(verifier=verifier, fixture=name):
                    entry = self.entry_of(COPIES, verifier, name)
                    self.assertEqual(
                        carried.observed_verdict(entry),
                        "ACCEPT",
                        f"the {verifier} verifier does not accept the valid fixtures/{name} once its claim set "
                        f"is signed in JWS General JSON form\n{carried.report(run)}",
                    )
                    self.assertEqual(entry.word, "PASS")
                    self.assertEqual(entry.kind, f"[{self.data[name]['fixtureType']}]")
                    self.assertEqual(entry.details[0], f"{carried.EXPECTED_PREFIX}ACCEPT")

    def test_node_and_python_print_the_same_entry_for_every_copy(self) -> None:
        for folder in self.folders:
            for name in self.copies:
                with self.subTest(folder=folder, fixture=name):
                    self.assertEqual(
                        self.entry_of(folder, "node", name),
                        self.entry_of(folder, "python", name),
                        f"the node and the python verifier give {folder}/{name} different entries",
                    )

    def test_control_a_changed_signature_byte_is_a_bad_signature(self) -> None:
        for name, text in self.copies.items():
            with self.subTest(fixture=name, check="one byte of the signature"):
                control = self.texts[CONTROL][name]
                copy_entry = json.loads(text)["tokenGeneral"]["signatures"][0]
                control_entry = json.loads(control)["tokenGeneral"]["signatures"][0]
                before, after = b64url_decode(copy_entry["signature"]), b64url_decode(control_entry["signature"])
                self.assertEqual(len(after), len(before))
                changed = [index for index in range(len(before)) if before[index] != after[index]]
                self.assertEqual(changed, [CONTROL_BYTE])
                # And nothing else of the file: with the signature put back, it is the copy.
                restored = control.replace(json.dumps(control_entry["signature"]), json.dumps(copy_entry["signature"]))
                self.assertTrue(restored == text, "the control differs from the copy by more than its signature")
        for verifier in COMMANDS:
            run = self.runs[CONTROL, verifier]
            with self.subTest(verifier=verifier, check="exit code"):
                self.assertEqual(run.returncode, 1, carried.report(run))
            for name in self.copies:
                with self.subTest(verifier=verifier, fixture=name):
                    entry = self.entry_of(CONTROL, verifier, name)
                    verdict = carried.observed_verdict(entry)
                    reject = carried.REJECT_RE.match(verdict)
                    self.assertIsNotNone(
                        reject,
                        f"the {verifier} verifier observes {verdict!r} for fixtures/{name} in general form with "
                        f"one byte of its signature changed\n{carried.report(run)}",
                    )
                    self.assertEqual(reject[1], CONTROL_CATEGORY, verdict)
                    self.assertIn("signatures[0]", reject[2])
                    self.assertIn(json.dumps(self.protected_header(name)["kid"]), reject[2])
                    # `expected` is as committed, ACCEPT, so the verifier reports the reject as a FAIL.
                    self.assertEqual(entry.word, "FAIL")


class SignedInGeneralFormTest(unittest.TestCase):
    """The helpers, over a key made here and a text written here."""

    KID = "key-made-here"
    HEADER = '{"alg":"EdDSA","typ":"JWT","kid":"key-made-here"}'
    PAYLOAD = '{"exp": 5.0}'

    @classmethod
    def setUpClass(cls) -> None:
        cls.key = Ed25519PrivateKey.generate()
        cls.keys = {cls.KID: cls.key}

    def token(self, header: str | None = None) -> str:
        """A compact token over `header` and PAYLOAD; its signature is not read by the helpers."""
        return f"{b64url((header or self.HEADER).encode())}.{b64url(self.PAYLOAD.encode())}.c2ln"

    def fixture(self, header: str | None = None, verdict: str = "ACCEPT") -> dict[str, Any]:
        return {"expected": {"verifyResult": verdict}, "token": self.token(header)}

    def text(self, header: str | None = None) -> str:
        return (
            '{\n  "name": "n",\n  "tokenForm": "compact",\n  "verifierState": {\n    "clockNumericDate": 5.0\n  },\n'
            '  "delegation": {\n    "delegatorToken": "d.e.f"\n  },\n  "presentations": 2.0,\n'
            '  "expected": {\n    "verifyResult": "ACCEPT"\n  },\n'
            f'  "token": "{self.token(header)}"\n}}\n'
        )

    def test_the_copy_is_the_text_with_a_signed_container_and_the_general_form(self) -> None:
        text = self.text()
        copy = signed_in_general_form(text, self.keys)
        container = json.loads(copy)["tokenGeneral"]
        entry = container["signatures"][0]
        self.assertEqual(container["payload"], b64url(self.PAYLOAD.encode()))
        self.assertEqual(b64url_decode(entry["protected"]).decode(), '{"alg":"EdDSA","kid":"key-made-here"}')
        self.key.public_key().verify(
            b64url_decode(entry["signature"]), f"{entry['protected']}.{container['payload']}".encode("ascii")
        )
        written = json.dumps(container, indent=2).replace("\n", "\n  ")
        head = text[: text.index('  "token": ')].replace('"tokenForm": "compact"', '"tokenForm": "general"')
        self.assertTrue(
            copy == f'{head}  "tokenGeneral": {written}\n}}\n', "a byte other than the token and its form changed"
        )
        # The number literals are the text's: 5.0 and 2.0 are not rewritten as 5 and 2.
        self.assertIn('"clockNumericDate": 5.0\n', copy)
        self.assertIn('"presentations": 2.0,\n', copy)

    def test_a_kid_without_a_key_is_an_error(self) -> None:
        other = self.HEADER.replace(self.KID, "key-not-in-the-file")
        with self.assertRaisesRegex(LookupError, 'no key for kid "key-not-in-the-file"'):
            signed_in_general_form(self.text(other), self.keys)
        with self.assertRaises(LookupError):
            signed_container(self.fixture('{"alg":"EdDSA","typ":"JWT"}'), self.keys)
        for kid in ("key-not-in-the-file", None, 3):
            with self.subTest(kid=kid), self.assertRaises(LookupError):
                key_of(kid, self.keys)

    def test_the_key_file_gives_one_key_for_each_kid(self) -> None:
        seed = bytes(range(32)).hex()
        entry = {"kid": "a", "ed25519SeedHex": seed}
        keys = signing_keys(json.dumps({"keys": [entry, {**entry, "kid": "b"}]}))
        self.assertEqual(sorted(keys), ["a", "b"])
        # An entry of another suite gives no EdDSA key, and its kid is then without one.
        keys = signing_keys(json.dumps({"keys": [entry, {"kid": "pqc", "mlDsa65SeedHex": seed}]}))
        self.assertEqual(sorted(keys), ["a"])
        with self.assertRaises(LookupError):
            key_of("pqc", keys)
        for repeated in (entry, {"kid": "a", "mlDsa65SeedHex": seed}):
            with self.subTest(repeated=sorted(repeated)), self.assertRaises(ValueError):
                signing_keys(json.dumps({"keys": [entry, repeated]}))

    def test_a_kind_without_a_copy_is_named(self) -> None:
        self.assertEqual(uncovered_kinds(KINDS), [])
        self.assertEqual(uncovered_kinds(["cgt", "cgt"]), ["ait", "da", "bac"])
        for kind in KINDS:
            with self.subTest(kind=kind):
                self.assertEqual(uncovered_kinds([other for other in KINDS if other != kind]), [kind])

    def test_a_source_is_told_by_its_verdict_and_its_alg(self) -> None:
        mldsa = self.HEADER.replace("EdDSA", LEFT_OUT_ALG)
        self.assertTrue(is_source(self.fixture()))
        self.assertFalse(is_source(self.fixture(verdict="REJECT")))
        self.assertFalse(is_source(self.fixture(mldsa)))
        # By the alg, not by the name: a name that says ML-DSA-65 or EdDSA changes nothing.
        self.assertTrue(is_source({**self.fixture(), "name": "aap-v1/cgt-mldsa65-compact-valid"}))
        self.assertFalse(is_source({**self.fixture(mldsa), "name": "aap-v1/cgt-compact-valid"}))
        self.assertFalse(is_source({"expected": {"verifyResult": "ACCEPT"}, "tokenGeneral": {}}))
        self.assertFalse(is_source({"expected": {"verifyResult": "ACCEPT"}, "token": "a.b"}))
        with self.assertRaises(ValueError):
            signed_container(self.fixture(mldsa), {self.KID: self.key})
        with self.assertRaises(ValueError):
            signed_container({"tokenGeneral": {}}, self.keys)

    def test_another_layout_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            signed_in_general_form(self.text().rstrip("\n"), self.keys)
        with self.assertRaises(ValueError):
            signed_in_general_form(self.text().replace('  "tokenForm": "compact",\n', ""), self.keys)

    def test_the_control_changes_one_byte_of_the_signature_alone(self) -> None:
        copy = signed_in_general_form(self.text(), self.keys)
        control = with_signature_byte_changed(copy)
        before = json.loads(copy)["tokenGeneral"]["signatures"][0]
        after = json.loads(control)["tokenGeneral"]["signatures"][0]
        self.assertEqual(after["protected"], before["protected"])
        old, new = b64url_decode(before["signature"]), b64url_decode(after["signature"])
        self.assertEqual(len(new), len(old))
        self.assertEqual([index for index in range(len(old)) if old[index] != new[index]], [CONTROL_BYTE])
        self.assertTrue(with_signature_byte_changed(control) == copy, "changing the byte twice is not the copy")
        with self.assertRaises(InvalidSignature):
            self.key.public_key().verify(new, f"{after['protected']}.{b64url(self.PAYLOAD.encode())}".encode("ascii"))


if __name__ == "__main__":
    unittest.main()
