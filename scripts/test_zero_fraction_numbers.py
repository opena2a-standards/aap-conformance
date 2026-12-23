#!/usr/bin/env python3
"""Tests that both reference verifiers read a number written with a zero fraction as that integer.

JSON.parse cannot tell 2.0 from 2, so the Node verifier reads a number written
with a zero fraction as the integer it names. Python's json.loads gives a
float for it, which the Python verifier once refused as an integer:
`presentations: 2.0` presented the token once (ACCEPT, where Node rejected
REPLAYED_JTI) and `"exp":1780315500.0` rejected CLAIM_SCHEMA (where Node
accepted). These tests check that:

  - the two fixtures that pin the reading hold the literal in their bytes
    (`"presentations": 2.0` in the fixture file, `"exp":1780315500.0` in the
    signed claim set; JSON.stringify would write 2 and 1780315500, and the
    fixtures would test the integers again) and differ from their control
    fixtures in nothing else that is verified;
  - for `presentations` written as JSON text, the Python verifier loaded as a
    module and the Node verifier imported by a separate script give the same
    outcome: a whole number written with a zero fraction or an exponent
    presents the token that many times, one below 1 raises, and a number with
    a fraction keeps the default of one presentation;
  - for a claim set re-signed here with one integer claim rewritten, both
    verifiers give the same result, reason included: the integer's own
    verdict when it is written with a zero fraction or an exponent, and
    CLAIM_SCHEMA when it has a fraction;
  - a token, and its delegator token, re-signed with every integer in the
    claim set written with a zero fraction gives, in both verifiers, exactly
    the result of the fixture it was made from;
  - both CLIs print the same report over the two fixtures and their controls
    and pass them.

Tokens are re-signed with the published test seeds in vectors/test-keys.json,
so a rewritten claim set carries a signature that verifies and the number is
the only thing that differs.

The fixture tests need the `cryptography` package only for the signature
check, and are otherwise dependency-free. The verifier tests need the Python
verifier's dependencies (verifiers/python/requirements.txt) installed for the
interpreter that runs them, node on PATH and the Node dependency installed
(`npm install`), and are skipped without them.

Usage:
    python3 scripts/test_zero_fraction_numbers.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
TEST_KEYS = REPO_ROOT / "vectors" / "test-keys.json"
VERIFY = REPO_ROOT / "verifiers" / "python" / "verify.py"
NODE_VERIFY = REPO_ROOT / "verifiers" / "node" / "verify.mjs"
NODE = shutil.which("node")
NODE_DEPENDENCY = REPO_ROOT / "node_modules" / "@noble" / "post-quantum" / "package.json"
MISSING = [name for name in ("cryptography", "dilithium_py") if importlib.util.find_spec(name) is None]
MODULE_NAME = "aap_conformance_python_verifier_zero_fraction"

# The fixtures that pin the reading, and the fixture each is a variant of.
EXP_FIXTURE = "cgt-compact-expired-exp-zero-fraction"
EXP_CONTROL = "cgt-compact-expired"
PRESENTATIONS_FIXTURE = "cgt-compact-replayed-presentations-zero-fraction"
PRESENTATIONS_CONTROL = "cgt-compact-replayed"

BELOW_ONE = {"threw": "presentations must be at least 1"}
ACCEPT = {"accepted": True, "category": None, "reason": ""}
REPLAYED = "REPLAYED_JTI"
# `presentations` as JSON text on cgt-compact-valid's token, with the outcome:
# ACCEPT (one presentation), the category of the last of several
# presentations, or the error for a whole number below 1.
PRESENTATIONS = {
    "1": ACCEPT,
    "1.0": ACCEPT,
    "2": REPLAYED,
    "2.0": REPLAYED,
    "2.00": REPLAYED,
    "2e0": REPLAYED,
    "0.2e1": REPLAYED,
    "3.0": REPLAYED,
    "2.5": ACCEPT,
    "0.5": ACCEPT,
    "1e400": ACCEPT,
    "0": BELOW_ONE,
    "0.0": BELOW_ONE,
    "-0.0": BELOW_ONE,
    "-1.0": BELOW_ONE,
}

# One integer claim of a fixture's token rewritten as JSON text: (fixture,
# claim, text) -> the result both verifiers give, as (accepted, category,
# reason or None where only the two verifiers' agreement is checked). The
# clock of each fixture is 1780315230.
NOT_AN_INTEGER = 'claim "{}" must be {}'
CLAIM_CASES = {
    ("cgt-compact-valid", "exp", "1780315500.0"): (True, None, ""),
    ("cgt-compact-valid", "exp", "1780315500.000"): (True, None, ""),
    ("cgt-compact-valid", "exp", "1.7803155e9"): (True, None, ""),
    ("cgt-compact-valid", "exp", "17803155E2"): (True, None, ""),
    ("cgt-compact-valid", "iat", "1780315200.0"): (True, None, ""),
    ("cgt-compact-valid", "iat", "-0.0"): (True, None, ""),
    ("cgt-compact-valid", "trust_level", "4.0"): (True, None, ""),
    ("cgt-compact-valid", "exp", "1780315230.0"): (
        False,
        "EXPIRED",
        "token expired (exp 1780315230 <= clock 1780315230)",
    ),
    ("cgt-compact-valid", "exp", "1780315229.0"): (
        False,
        "EXPIRED",
        "token expired (exp 1780315229 <= clock 1780315230)",
    ),
    ("cgt-compact-valid", "exp", "1780315500.5"): (
        False,
        "CLAIM_SCHEMA",
        NOT_AN_INTEGER.format("exp", "a NumericDate integer"),
    ),
    ("cgt-compact-valid", "iat", "1780315200.25"): (
        False,
        "CLAIM_SCHEMA",
        NOT_AN_INTEGER.format("iat", "a NumericDate integer"),
    ),
    ("cgt-compact-valid", "exp", "1e400"): (
        False,
        "CLAIM_SCHEMA",
        NOT_AN_INTEGER.format("exp", "a NumericDate integer"),
    ),
    ("cgt-compact-valid", "exp", "-1.0"): (
        False,
        "CLAIM_SCHEMA",
        NOT_AN_INTEGER.format("exp", "a NumericDate integer"),
    ),
    ("cgt-compact-valid", "trust_level", "4.5"): (
        False,
        "CLAIM_SCHEMA",
        NOT_AN_INTEGER.format("trust_level", "an integer 0..4"),
    ),
    ("cgt-compact-valid", "trust_level", "5.0"): (
        False,
        "CLAIM_SCHEMA",
        NOT_AN_INTEGER.format("trust_level", "an integer 0..4"),
    ),
    ("da-compact-valid", "max_depth", "1.0"): (True, None, ""),
    ("da-compact-valid", "max_depth", "1.5"): (False, "CLAIM_SCHEMA", None),
    ("bac-compact-valid", "bac_level", "3.0"): (True, None, ""),
    ("bac-compact-valid", "exp", "1780315260.0"): (True, None, ""),
    ("bac-compact-valid", "bac_level", "2.5"): (False, "CLAIM_SCHEMA", NOT_AN_INTEGER.format("bac_level", "1, 2, or 3")),
    ("bac-compact-ttl-exceeded", "exp", "1780315500.0"): (
        False,
        "TTL_WINDOW",
        "BAC validity window exp - iat = 300s exceeds the 60-second cap (AAP-SPEC §6.1)",
    ),
}

# Fixtures whose token (and delegator token, where there is one) is re-signed
# with every integer in the claim set written with a zero fraction; the result
# must be the fixture's own. They cover each token type, integers nested in
# authorization_details, and the reasons that print a claim's value.
WHOLE_CLAIM_SET_FIXTURES = (
    "ait-compact-valid",
    "cgt-compact-valid",
    "cgt-compact-fgc-valid",
    "cgt-compact-expired",
    "da-compact-valid",
    "da-compact-fgc-valid",
    "da-compact-outlives-delegator",
    "da-compact-depth-exceeds-remaining",
    "da-compact-depth-exceeds-peer-cap",
    "da-compact-past-terminal-depth",
    "bac-compact-valid",
    "bac-compact-session-valid",
    "bac-compact-ttl-exceeded",
)

# A JSON string, or a JSON number: the two tokens told apart when rewriting
# the numbers of a compact claim set, so digits inside a string are left alone.
JSON_STRING_OR_NUMBER = re.compile(r'"(?:[^"\\]|\\.)*"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')
INTEGER_LITERAL = re.compile(r"-?[0-9]+")

# A script that imports the Node verifier as another program would. Its
# arguments are the module URL and fixture paths; it prints one outcome line
# per path, in order.
CONSUMER = r"""
const [moduleUrl, ...paths] = process.argv.slice(2);
const verifier = await import(moduleUrl);
const { readFileSync } = await import("node:fs");
for (const path of paths) {
  const input = JSON.parse(readFileSync(path, "utf8"));
  let outcome;
  try {
    const { accepted, category, reason } = verifier.verifyFixture(input);
    outcome = { accepted, category, reason };
  } catch (err) {
    outcome = { threw: err?.message };
  }
  console.log(JSON.stringify(outcome));
}
"""


def fixture_text(name: str) -> str:
    return (FIXTURES / f"{name}.json").read_text(encoding="utf-8")


def load_fixture(name: str) -> dict:
    return json.loads(fixture_text(name))


def b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def claim_set_text(token: str) -> str:
    """The claim set of a compact token, as the JSON text that was signed."""
    return b64url_decode(token.split(".")[1]).decode("utf-8")


def resign(token: str, claims_text: str) -> str:
    """`token` with its claim set replaced by `claims_text`, signed by the key its header names."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    header_segment = token.split(".")[0]
    kid = json.loads(b64url_decode(header_segment))["kid"]
    seeds = {
        entry["kid"]: entry["ed25519SeedHex"]
        for entry in json.loads(TEST_KEYS.read_text(encoding="utf-8"))["keys"]
        if "ed25519SeedHex" in entry
    }
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seeds[kid]))
    signing_input = f"{header_segment}.{b64url(claims_text.encode('utf-8'))}"
    return f"{signing_input}.{b64url(key.sign(signing_input.encode('ascii')))}"


def with_claim_text(token: str, claim: str, text: str) -> str:
    """`token` re-signed with the top-level integer claim `claim` written as `text`."""
    claims = claim_set_text(token)
    pattern = re.compile(rf'("{re.escape(claim)}":)-?[0-9]+(?=[,}}])')
    rewritten, count = pattern.subn(lambda m: m.group(1) + text, claims)
    if count != 1:
        raise AssertionError(f'claim "{claim}" is not one integer member of {claims}')
    return resign(token, rewritten)


def with_zero_fractions(token: str) -> tuple[str, int]:
    """`token` re-signed with every integer of its claim set written with a zero fraction.

    Returns the token and the number of integers rewritten.
    """
    count = 0

    def rewrite(match: re.Match[str]) -> str:
        nonlocal count
        literal = match.group(0)
        if not INTEGER_LITERAL.fullmatch(literal):
            return literal  # a string, or a number that already has a fraction
        count += 1
        return f"{literal}.0"

    rewritten = JSON_STRING_OR_NUMBER.sub(rewrite, claim_set_text(token))
    return resign(token, rewritten), count


def report(proc: subprocess.CompletedProcess[str]) -> str:
    return f"exit {proc.returncode}\nstdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-2000:]}"


class ZeroFractionFixtureTest(unittest.TestCase):
    def test_presentations_fixture_bytes_hold_the_literal(self) -> None:
        # The description names 2.0 as well, so the literal is matched where it
        # is the member's value; JSON.stringify writes 2.
        text = fixture_text(PRESENTATIONS_FIXTURE)
        self.assertRegex(text, r'\n  "presentations": 2\.0,\n')
        presentations = json.loads(text)["presentations"]
        self.assertIsInstance(presentations, float)
        self.assertEqual(presentations, 2)
        self.assertRegex(fixture_text(PRESENTATIONS_CONTROL), r'\n  "presentations": 2,\n')

    def test_presentations_fixture_differs_from_the_replayed_fixture_only_in_the_literal(self) -> None:
        fixture, control = load_fixture(PRESENTATIONS_FIXTURE), load_fixture(PRESENTATIONS_CONTROL)
        self.assertEqual(list(fixture), list(control))
        for member in fixture:
            if member not in ("name", "description"):
                self.assertEqual(fixture[member], control[member], member)
        self.assertEqual(fixture["expected"]["verifyResult"], "REJECT")
        self.assertEqual(fixture["expected"]["rejectCategory"], "REPLAYED_JTI")

    def test_exp_fixture_claim_set_bytes_hold_the_literal(self) -> None:
        fixture, control = load_fixture(EXP_FIXTURE), load_fixture(EXP_CONTROL)
        claims, control_claims = claim_set_text(fixture["token"]), claim_set_text(control["token"])
        self.assertIn('"exp":1780315500,', control_claims)
        self.assertEqual(claims, control_claims.replace('"exp":1780315500,', '"exp":1780315500.0,'))
        exp = json.loads(claims)["exp"]
        self.assertIsInstance(exp, float)
        self.assertEqual(exp, 1780315500)
        # The same header and key, and no other verification input differs.
        self.assertEqual(fixture["token"].split(".")[0], control["token"].split(".")[0])
        self.assertEqual(list(fixture), list(control))
        for member in fixture:
            if member not in ("name", "description", "token"):
                self.assertEqual(fixture[member], control[member], member)
        self.assertEqual(fixture["expected"]["verifyResult"], "REJECT")
        self.assertEqual(fixture["expected"]["rejectCategory"], "EXPIRED")

    @unittest.skipIf(importlib.util.find_spec("cryptography") is None, "the cryptography package is not installed")
    def test_exp_fixture_token_is_the_expired_cgt_resigned_with_the_literal(self) -> None:
        # Ed25519 signing is deterministic, so the fixture's token is exactly
        # what re-signing cgt-compact-expired's claim set with exp rewritten gives.
        control = load_fixture(EXP_CONTROL)
        self.assertEqual(load_fixture(EXP_FIXTURE)["token"], with_claim_text(control["token"], "exp", "1780315500.0"))
        self.assertEqual(control["token"], resign(control["token"], claim_set_text(control["token"])))


@unittest.skipIf(MISSING, f"the Python verifier's dependencies are not installed: {', '.join(MISSING)}")
@unittest.skipUnless(NODE, "node is not on PATH")
@unittest.skipUnless(NODE_DEPENDENCY.is_file(), "the Node dependency is not installed; run npm install")
class ZeroFractionVerdictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location(MODULE_NAME, VERIFY)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        cls.verifier = module
        cls.tmp = tempfile.TemporaryDirectory()
        cls.consumer = Path(cls.tmp.name) / "consumer.mjs"
        cls.consumer.write_text(CONSUMER, encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        sys.modules.pop(MODULE_NAME, None)
        cls.tmp.cleanup()

    def python_outcome(self, text: str) -> dict:
        try:
            result = self.verifier.verify_fixture(json.loads(text))
        except Exception as exc:  # reported, so a raise is compared like a result
            return {"threw": str(exc)}
        return {"accepted": result.accepted, "category": result.category, "reason": result.reason}

    def both(self, texts: list[str]) -> list[tuple[dict, dict]]:
        """(Python outcome, Node outcome) of verifying each fixture, given as JSON text.

        Both verifiers read the same text, so each sees a number as it was
        written: json.loads here, JSON.parse in the consumer script.
        """
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for index, text in enumerate(texts):
                path = Path(tmp) / f"input-{index:03d}.json"
                path.write_text(text, encoding="utf-8")
                paths.append(str(path))
            proc = subprocess.run(
                [NODE, str(self.consumer), NODE_VERIFY.as_uri(), *paths],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=300,
            )
        self.assertEqual(proc.returncode, 0, report(proc))
        node = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(node), len(texts), report(proc))
        return [(self.python_outcome(text), outcome) for text, outcome in zip(texts, node)]

    def test_presentations_with_a_zero_fraction_is_that_integer_in_both(self) -> None:
        fixture = load_fixture("cgt-compact-valid")
        fixture["presentations"] = "PRESENTATIONS"
        template = json.dumps(fixture, indent=2)
        self.assertEqual(template.count('"PRESENTATIONS"'), 1)
        texts = [template.replace('"PRESENTATIONS"', written) for written in PRESENTATIONS]
        for (written, want), (py, node) in zip(PRESENTATIONS.items(), self.both(texts)):
            with self.subTest(presentations=written):
                self.assertEqual(py, node, "the two verifiers differ")
                if want == REPLAYED:
                    self.assertEqual((py.get("accepted"), py.get("category")), (False, REPLAYED), py)
                else:
                    self.assertEqual(py, want)

    def test_an_integer_claim_with_a_zero_fraction_is_that_integer_in_both(self) -> None:
        texts = []
        for name, claim, written in CLAIM_CASES:
            fixture = load_fixture(name)
            fixture["token"] = with_claim_text(fixture["token"], claim, written)
            self.assertIn(f'"{claim}":{written}', claim_set_text(fixture["token"]))
            texts.append(json.dumps(fixture, indent=2))
        for ((name, claim, written), want), (py, node) in zip(CLAIM_CASES.items(), self.both(texts)):
            with self.subTest(fixture=name, claim=claim, written=written):
                self.assertEqual(py, node, "the two verifiers differ")
                accepted, category, reason = want
                self.assertEqual((py.get("accepted"), py.get("category")), (accepted, category), py)
                if reason is not None:
                    self.assertEqual(py["reason"], reason)

    def test_a_claim_set_written_with_zero_fractions_gives_the_fixtures_own_result_in_both(self) -> None:
        texts = []
        for name in WHOLE_CLAIM_SET_FIXTURES:
            fixture = load_fixture(name)
            texts.append(json.dumps(fixture, indent=2))
            fixture["token"], rewritten = with_zero_fractions(fixture["token"])
            self.assertGreaterEqual(rewritten, 2, name)  # iat and exp at least
            self.assertNotRegex(claim_set_text(fixture["token"]), r'"(?:iat|exp)":[0-9]+[,}]', name)
            if "delegation" in fixture:
                fixture["delegation"]["delegatorToken"], _ = with_zero_fractions(fixture["delegation"]["delegatorToken"])
            texts.append(json.dumps(fixture, indent=2))
        outcomes = self.both(texts)
        for index, name in enumerate(WHOLE_CLAIM_SET_FIXTURES):
            (own, node_own), (py, node) = outcomes[2 * index], outcomes[2 * index + 1]
            with self.subTest(fixture=name):
                expected = load_fixture(name)["expected"]
                self.assertEqual(own, node_own, "the two verifiers differ on the fixture itself")
                self.assertEqual(own["accepted"], expected["verifyResult"] == "ACCEPT")
                self.assertEqual(own["category"], expected.get("rejectCategory"))
                self.assertEqual(py, own, "Python: zero fractions changed the result")
                self.assertEqual(node, own, "Node: zero fractions changed the result")

    def test_both_clis_print_the_same_report_and_pass_the_zero_fraction_fixtures(self) -> None:
        names = (EXP_CONTROL, EXP_FIXTURE, PRESENTATIONS_CONTROL, PRESENTATIONS_FIXTURE)
        with tempfile.TemporaryDirectory() as tmp:
            for name in names:
                shutil.copyfile(FIXTURES / f"{name}.json", Path(tmp) / f"{name}.json")
            python = subprocess.run(
                [sys.executable, str(VERIFY), tmp], capture_output=True, text=True, encoding="utf-8", timeout=300
            )
            node = subprocess.run(
                [NODE, str(NODE_VERIFY), tmp], capture_output=True, text=True, encoding="utf-8", timeout=300
            )
        n = len(names)
        for name, proc in (("python", python), ("node", node)):
            self.assertEqual(proc.stdout.splitlines()[-1:], [f"summary: {n} pass, 0 fail ({n} fixtures)"], f"{name}\n{report(proc)}")
            self.assertEqual(proc.returncode, 0, f"{name}\n{report(proc)}")
        self.assertEqual(python.stdout, node.stdout)
        # The expired fixture and its zero-fraction variant print one reason:
        # exp is shown as the integer it was read as.
        expired = "       observed: REJECT[EXPIRED: token expired (exp 1780315500 <= clock 1780315501)]"
        self.assertEqual(python.stdout.splitlines().count(expired), 2, python.stdout)
        self.assertEqual(len(re.findall(r"observed: REJECT\[REPLAYED_JTI: ", python.stdout)), 2, python.stdout)


if __name__ == "__main__":
    unittest.main()
