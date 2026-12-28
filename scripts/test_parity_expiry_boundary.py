#!/usr/bin/env python3
"""Tests that the two reference verifiers agree at the expiry boundary: clock at exp-1, exp and exp+1.

scripts/test_clock_past_expiry.py holds that both verifiers reject every valid
fixture once the clock is far past its exp. A verifier that compared the clock
with exp by >= and one that compared by > would both pass that, and both pass
the committed fixtures, yet answer differently for a token presented at its exp.

For each file in fixtures/ that expects ACCEPT and whose token payload carries
an exp claim, these tests write three copies to one temporary folder in which
only verifierState.clockNumericDate differs, set to that exp minus one, that
exp and that exp plus one. They run each verifier over that folder with the
command README.md gives, and check that

  - the two print the same lines and exit with the same code;
  - each verifier reports a verdict for every copy, and for no fixture goes
    from a reject back to an accept as the clock rises.

They do not check which of the three clocks is the first to reject: that is for
the specification to say. Nothing else in a copy changes, `expected` included,
so a verifier reports a copy it rejects as a FAIL and exits nonzero; what is
read here is the verdict it observed.

Every file the tests write is in a temporary folder; fixtures/ is only read.
The copies are made with the helpers of scripts/test_clock_past_expiry.py, which
refuse a copy that differs from its fixture in more than the clock.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_parity_expiry_boundary.py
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
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import test_clock_past_expiry as expiry  # noqa: E402
import test_verifier_output_parity as parity  # noqa: E402

FIXTURES = REPO_ROOT / "fixtures"
# README.md's commands, run from the repository root; the folder is appended.
COMMANDS = {
    "node": ["node", "verifiers/node/verify.mjs"],
    "python": [sys.executable, "verifiers/python/verify.py"],
}

# The clocks a fixture is judged at, as seconds from its exp, in rising order,
# with the name each has in the file name of the copy.
OFFSETS = {-1: "exp-minus-1", 0: "exp", 1: "exp-plus-1"}

# The verdict at the start of what a verifier says it observed.
VERDICT_RE = re.compile(r"ACCEPT$|REJECT(?=\[)")


def whole_number(name: str, exp: object) -> int:
    """The exp of the token in the fixture file `name`, as an integer."""
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp != int(exp):
        raise ValueError(f"{name}: exp is not a whole number: {exp!r}")
    return int(exp)


def copy_name(name: str, offset: int) -> str:
    """The file name of the copy of the fixture file `name` at `offset` seconds from its exp."""
    return f"{name.removesuffix('.json')}.{OFFSETS[offset]}.json"


def observed_verdicts(stdout: str) -> dict[str, str]:
    """ACCEPT or REJECT for each file a verifier observed a verdict for, by file name."""
    observed = expiry.observed_verdicts(stdout)
    return {name: match[0] for name, text in observed.items() if (match := VERDICT_RE.match(text))}


def returns_to_accept(verdicts: list[str]) -> bool:
    """Whether a reject is followed by an accept in `verdicts`, given in rising clock order."""
    return any(pair == ("REJECT", "ACCEPT") for pair in zip(verdicts, verdicts[1:]))


class ParityExpiryBoundaryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # The exp of each fixture that expects ACCEPT and carries one, by file name.
        cls.exps: dict[str, int] = {}
        with tempfile.TemporaryDirectory() as tmp:
            for path in sorted(FIXTURES.glob("*.json")):
                text = path.read_bytes().decode("utf-8")
                fixture = json.loads(text)
                if fixture["expected"]["verifyResult"].upper() != "ACCEPT":
                    continue
                claims = expiry.token_claims(path.name, fixture)
                if "exp" not in claims:
                    continue
                exp = whole_number(path.name, claims["exp"])
                cls.exps[path.name] = exp
                for offset in OFFSETS:
                    copy = expiry.with_clock(path.name, text, exp + offset)
                    (Path(tmp) / copy_name(path.name, offset)).write_bytes(copy.encode("utf-8"))
            cls.runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in COMMANDS.items()
            }
        # Bytes, decoded here: text mode would turn a "\r\n" into "\n" and hide it.
        cls.stdout = {verifier: run.stdout.decode("utf-8") for verifier, run in cls.runs.items()}

    def setUp(self) -> None:
        # In setUp, so that no test here can pass without a fixture to judge.
        self.assertTrue(self.exps, f"no fixture under {FIXTURES} expects ACCEPT and carries exp")

    def test_both_verifiers_print_the_same_lines(self) -> None:
        difference = parity.first_difference(self.stdout["node"], self.stdout["python"])
        if difference is not None:
            self.fail(difference)

    def test_both_verifiers_exit_with_the_same_code(self) -> None:
        stderr = {verifier: run.stderr.decode("utf-8", "replace")[-2000:] for verifier, run in self.runs.items()}
        self.assertEqual(self.runs["node"].returncode, self.runs["python"].returncode, f"stderr: {stderr}")

    def test_each_verifier_gives_a_verdict_for_every_copy(self) -> None:
        copies = sorted(copy_name(name, offset) for name in self.exps for offset in OFFSETS)
        for verifier, run in self.runs.items():
            with self.subTest(verifier=verifier):
                stderr = run.stderr.decode("utf-8", "replace")
                self.assertEqual(
                    sorted(observed_verdicts(self.stdout[verifier])),
                    copies,
                    f"exit {run.returncode}\nstdout:\n{self.stdout[verifier][-2000:]}\nstderr:\n{stderr[-2000:]}",
                )

    def test_no_reject_returns_to_accept_as_the_clock_rises(self) -> None:
        for verifier in COMMANDS:
            observed = observed_verdicts(self.stdout[verifier])
            for name, exp in self.exps.items():
                with self.subTest(verifier=verifier, fixture=name):
                    verdicts = [observed.get(copy_name(name, offset), "(none)") for offset in OFFSETS]
                    self.assertNotIn("(none)", verdicts, "a copy has no verdict")
                    self.assertFalse(
                        returns_to_accept(verdicts),
                        f"verdicts at clocks {[exp + offset for offset in OFFSETS]}: {verdicts}",
                    )


class ReturnsToAcceptTest(unittest.TestCase):
    def test_only_an_accept_after_a_reject_counts(self) -> None:
        for verdicts, want in (
            (["ACCEPT", "ACCEPT", "ACCEPT"], False),
            (["ACCEPT", "ACCEPT", "REJECT"], False),
            (["ACCEPT", "REJECT", "REJECT"], False),
            (["REJECT", "REJECT", "REJECT"], False),
            (["ACCEPT", "REJECT", "ACCEPT"], True),
            (["REJECT", "ACCEPT", "ACCEPT"], True),
            (["REJECT", "REJECT", "ACCEPT"], True),
        ):
            with self.subTest(verdicts=verdicts):
                self.assertEqual(returns_to_accept(verdicts), want)


if __name__ == "__main__":
    unittest.main()
