#!/usr/bin/env python3
"""Tests that both reference verifiers reject, rather than crash on, a structurally malformed token.

Every committed fixture carries a well-formed JWS. These tests take
fixtures/cgt-compact-valid.json, which both verifiers accept, and replace its
`token` with one that is not a well-formed JWS carrying a claim set:

  - an empty string;
  - two segments instead of three (the signature segment is dropped);
  - a character outside the base64url alphabet in one segment, for each of the
    three segments. The character is "+", which is in the standard base64
    alphabet, so a lenient decoder would let it through;
  - a header segment that decodes to bytes that are not JSON;
  - a payload segment that decodes to JSON that is not an object: an array, and
    null. These are signed with the published test seed of the token's key in
    vectors/test-keys.json, because the payload is only parsed once the
    signature verifies.

Each verifier is run as a command-line program over a temporary folder holding
the variants. The tests check that it observes a reject for every variant, with
the category given here, that it prints no stack trace or uncaught exception,
and that the two verifiers agree. `expected` still says ACCEPT in a variant, so
the verifiers report it as a FAIL; what is read here is the verdict they
observed. The wording of a reason is not compared, because it can quote each
language's own JSON parser.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_malformed_token.py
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
VALID_FIXTURE = REPO_ROOT / "fixtures" / "cgt-compact-valid.json"
TEST_KEYS = REPO_ROOT / "vectors" / "test-keys.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}

ENTRY_RE = re.compile(r"(?:PASS|FAIL)  (.+\.json)  [\[(]")
OBSERVED_PREFIX = "       observed: "
REJECT_RE = re.compile(r"REJECT\[([A-Z_]+): ")
# What an uncaught error leaves in the output: Python's traceback header, a
# frame of a Node stack ("    at main (file:///...)") and the "Node.js v..."
# line Node prints after an uncaught error.
UNCAUGHT_RE = re.compile(r"^Traceback \(most recent call last\)|^\s+at \S|^Node\.js v\d", re.MULTILINE)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def with_payload(token: str, payload: bytes) -> str:
    """`token` with `payload` in place of its claim set, signed by the key its header names."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    header = token.split(".")[0]
    kid = json.loads(b64url_decode(header))["kid"]
    keys = json.loads(TEST_KEYS.read_text(encoding="utf-8"))["keys"]
    seed = next(entry["ed25519SeedHex"] for entry in keys if entry["kid"] == kid)
    signing_input = f"{header}.{b64url(payload)}"
    signature = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed)).sign(signing_input.encode("ascii"))
    return f"{signing_input}.{b64url(signature)}"


def with_foreign_character(token: str, index: int) -> str:
    """`token` with the middle character of segment `index` replaced by "+"."""
    segments = token.split(".")
    middle = len(segments[index]) // 2
    segments[index] = segments[index][:middle] + "+" + segments[index][middle + 1 :]
    return ".".join(segments)


def malformed_tokens(token: str) -> dict[str, tuple[str, str]]:
    """The malformed variants of the compact `token`: by name, the token and its reject category."""
    header, payload, signature = token.split(".")
    return {
        "empty-string": ("", "MALFORMED_TOKEN"),
        "two-segments": (f"{header}.{payload}", "MALFORMED_TOKEN"),
        "header-not-base64url": (with_foreign_character(token, 0), "MALFORMED_TOKEN"),
        "payload-not-base64url": (with_foreign_character(token, 1), "MALFORMED_TOKEN"),
        "signature-not-base64url": (with_foreign_character(token, 2), "MALFORMED_TOKEN"),
        "header-not-json": (f"{b64url(b'not JSON')}.{payload}.{signature}", "MALFORMED_HEADER"),
        "payload-json-array": (with_payload(token, b"[]"), "MALFORMED_PAYLOAD"),
        "payload-json-null": (with_payload(token, b"null"), "MALFORMED_PAYLOAD"),
    }


def observed_verdicts(stdout: str) -> dict[str, str]:
    """What a verifier observed for each file, by file stem, from its standard output.

    A file it reported without an observed verdict (a load or verify error) maps
    to the line that reports it.
    """
    verdicts: dict[str, str] = {}
    current = None
    for line in stdout.splitlines():
        entry = ENTRY_RE.match(line)
        if entry:
            current = Path(entry[1]).stem
            verdicts[current] = line
        elif current is not None and line.startswith(OBSERVED_PREFIX):
            verdicts[current] = line.removeprefix(OBSERVED_PREFIX)
    return verdicts


class MalformedTokenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = json.loads(VALID_FIXTURE.read_text(encoding="utf-8"))
        cls.variants = malformed_tokens(cls.fixture["token"])

    def run_verifiers(self, tokens: dict[str, str]) -> dict[str, subprocess.CompletedProcess[str]]:
        """Each verifier's run over a temporary folder with one copy of the fixture per token."""
        with tempfile.TemporaryDirectory() as tmp:
            for name, token in tokens.items():
                copy = dict(self.fixture, token=token)
                (Path(tmp) / f"{name}.json").write_text(json.dumps(copy, indent=2) + "\n", encoding="utf-8")
            return {
                verifier: subprocess.run(
                    [*command, tmp], cwd=REPO_ROOT, capture_output=True, encoding="utf-8", timeout=300
                )
                for verifier, command in COMMANDS.items()
            }

    def test_the_well_formed_token_is_accepted(self) -> None:
        # The controls: the committed token, and the same claim set signed here.
        # So the malformed token is what a variant is rejected for, and the
        # signature of a variant with another payload verifies.
        token = self.fixture["token"]
        controls = {"committed": token, "signed-here": with_payload(token, b64url_decode(token.split(".")[1]))}
        for verifier, run in self.run_verifiers(controls).items():
            with self.subTest(verifier=verifier):
                self.assertEqual(observed_verdicts(run.stdout), dict.fromkeys(controls, "ACCEPT"), run.stderr)

    def test_both_verifiers_reject_every_malformed_token(self) -> None:
        runs = self.run_verifiers({name: token for name, (token, _) in self.variants.items()})
        categories: dict[str, dict[str, str | None]] = {}
        for verifier, run in runs.items():
            with self.subTest(verifier=verifier):
                self.assertIsNone(UNCAUGHT_RE.search(run.stdout + "\n" + run.stderr), run.stdout + run.stderr)
                self.assertEqual(run.stderr, "")
            verdicts = observed_verdicts(run.stdout)
            categories[verifier] = {}
            for name, (_, category) in self.variants.items():
                with self.subTest(verifier=verifier, variant=name):
                    observed = verdicts.get(name, "(not reported)")
                    reject = REJECT_RE.match(observed)
                    categories[verifier][name] = reject[1] if reject else None
                    self.assertIsNotNone(reject, f"expected a reject, observed: {observed}")
                    self.assertEqual(reject[1], category, observed)
        self.assertEqual(categories["python"], categories["node"], "the verifiers do not agree")


if __name__ == "__main__":
    unittest.main()
