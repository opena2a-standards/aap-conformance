#!/usr/bin/env python3
"""Tests that both reference verifiers reject every valid fixture that carries exp once the clock is far past it.

The fixture set pins an expired token only for CGT tokens in the compact form
(cgt-compact-expired.json and cgt-compact-expired-clock-zero-fraction.json).
These tests hold the same for every token type and form the set carries: for
each file in fixtures/ that expects ACCEPT and whose token payload carries an
exp claim they write one copy to a temporary folder in which only
verifierState.clockNumericDate differs, set to that exp plus ten years, run
each verifier over that folder, and check that it

  - reports every copy with an observed verdict and ends with its summary line,
    with no Python traceback and no uncaught Node stack in its output;
  - observes a reject for every copy, with the reject category
    fixtures/cgt-compact-expired.json pins.

Nothing else in a copy changes, `expected` included, so the verifiers report
each copy as a FAIL; what is read here is the verdict they observed.

exp is read from the payload segment of `token` for a compact fixture and from
the payload of `tokenGeneral` for a General JSON one, without verifying
anything. A fixture that expects ACCEPT and whose payload has no exp has no
expiry to move the clock past and is left out; the names of the ones left out
are written to standard error when the tests run. Today there is none: all
four token types require exp, so every fixture that expects ACCEPT is covered.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_clock_past_expiry.py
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
EXPIRED_FIXTURE = FIXTURES / "cgt-compact-expired.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}

# How far past exp the clock of a copy is set: ten years of 365 days, in seconds.
PAST_EXPIRY_SECONDS = 10 * 365 * 24 * 60 * 60
# The largest clock the verifiers judge; a larger one is rejected as not a
# clock, before the token's exp is read.
MAX_SAFE_INTEGER = 2**53 - 1

# The clock member as a fixture file writes it: the name and a JSON number.
CLOCK_RE = re.compile(r'("clockNumericDate"\s*:\s*)-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?')
ENTRY_RE = re.compile(r"(?:PASS|FAIL)  (.+\.json)  [\[(]")
OBSERVED_PREFIX = "       observed: "
# What an uncaught error leaves in the output: Python's traceback header, a
# frame of a Node stack and the "Node.js v..." line Node prints after one.
TRACEBACK = "Traceback (most recent call last)"
NODE_STACK_FRAME = re.compile(r"^\s+at \S", re.MULTILINE)
NODE_UNCAUGHT = re.compile(r"^Node\.js v\d", re.MULTILINE)


def token_claims(name: str, fixture: dict) -> dict:
    """The claims of the token in the fixture file `name`, read without verifying it."""
    if "token" in fixture:
        payload = fixture["token"].split(".")[1]
    elif "tokenGeneral" in fixture:
        payload = fixture["tokenGeneral"]["payload"]
    else:
        raise ValueError(f"{name}: the fixture has neither token nor tokenGeneral")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if not isinstance(claims, dict):
        raise ValueError(f"{name}: the token payload is not a JSON object")
    return claims


def clock_past(name: str, exp: object) -> int:
    """The clock for the copy of the fixture file `name`, whose token expires at `exp`."""
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp != int(exp):
        raise ValueError(f"{name}: exp is not a whole number: {exp!r}")
    clock = int(exp) + PAST_EXPIRY_SECONDS
    if not -MAX_SAFE_INTEGER <= clock <= MAX_SAFE_INTEGER:
        raise ValueError(f"{name}: exp plus ten years is not a safe integer: {clock}")
    return clock


def with_clock(name: str, text: str, clock: int) -> str:
    """The fixture file `name` holding `text`, with its clock replaced by `clock`.

    The replacement is made in the text, not by writing the parsed JSON out
    again, so that every other byte of the file is kept.
    """
    copy, count = CLOCK_RE.subn(lambda match: f"{match[1]}{clock}", text)
    if count != 1:
        raise ValueError(f"{name}: the clock is written in the file {count} times, not once")
    want = json.loads(text)
    if "clockNumericDate" not in want.get("verifierState", {}):
        raise ValueError(f"{name}: the clock in the file is not verifierState.clockNumericDate")
    want["verifierState"]["clockNumericDate"] = clock
    if json.loads(copy) != want:
        raise ValueError(f"{name}: the copy differs from the fixture in more than the clock")
    return copy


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


class ClockPastExpiryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.category = json.loads(EXPIRED_FIXTURE.read_text(encoding="utf-8"))["expected"]["rejectCategory"]
        # The copy of each fixture that expects ACCEPT and carries exp, by file
        # name, with the exp its token carries and the clock the copy is given.
        cls.copies: dict[str, str] = {}
        cls.moved: dict[str, tuple[int, int]] = {}
        # The fixtures that expect ACCEPT and carry no exp.
        cls.left_out: list[str] = []
        for path in sorted(FIXTURES.glob("*.json")):
            text = path.read_bytes().decode("utf-8")
            fixture = json.loads(text)
            if fixture["expected"]["verifyResult"].upper() != "ACCEPT":
                continue
            claims = token_claims(path.name, fixture)
            if "exp" not in claims:
                cls.left_out.append(path.name)
                continue
            clock = clock_past(path.name, claims["exp"])
            cls.copies[path.name] = with_clock(path.name, text, clock)
            cls.moved[path.name] = (int(claims["exp"]), clock)
        if cls.left_out:
            print(
                f"test_clock_past_expiry: left out, no exp in the token payload: {', '.join(cls.left_out)}",
                file=sys.stderr,
            )
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in cls.copies.items():
                (Path(tmp) / name).write_bytes(text.encode("utf-8"))
            cls.runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in COMMANDS.items()
            }

    def output(self, verifier: str) -> tuple[str, str]:
        run = self.runs[verifier]
        return run.stdout.decode("utf-8", "replace"), run.stderr.decode("utf-8", "replace")

    def test_at_least_one_fixture_is_covered(self) -> None:
        self.assertGreater(
            len(self.copies),
            0,
            f"no fixture under {FIXTURES} expects ACCEPT and carries exp (left out: {self.left_out})",
        )
        for name, (exp, clock) in self.moved.items():
            with self.subTest(fixture=name):
                self.assertEqual(clock - exp, PAST_EXPIRY_SECONDS)
                self.assertLessEqual(clock, MAX_SAFE_INTEGER)

    def test_neither_verifier_crashes_and_each_prints_a_verdict_for_every_copy(self) -> None:
        self.assertTrue(self.copies, f"no fixture under {FIXTURES} expects ACCEPT and carries exp")
        n = len(self.copies)
        for verifier in COMMANDS:
            stdout, stderr = self.output(verifier)
            detail = f"exit {self.runs[verifier].returncode}\nstdout:\n{stdout[-2000:]}\nstderr:\n{stderr[-2000:]}"
            with self.subTest(verifier=verifier):
                for text in (stdout, stderr):
                    self.assertNotIn(TRACEBACK, text, detail)
                    self.assertNotRegex(text, NODE_STACK_FRAME, detail)
                    self.assertNotRegex(text, NODE_UNCAUGHT, detail)
                verdicts = observed_verdicts(stdout)
                self.assertEqual(sorted(verdicts), sorted(self.copies), f"not every copy was reported\n{detail}")
                # Every copy still says ACCEPT in `expected`, so each is a FAIL
                # entry; the summary line shows the run reached its end.
                self.assertEqual(stdout.splitlines()[-1:], [f"summary: 0 pass, {n} fail ({n} fixtures)"], detail)
            for name in self.copies:
                with self.subTest(verifier=verifier, copy=name):
                    observed = verdicts.get(name, "(not reported)")
                    self.assertRegex(observed, r"^(ACCEPT$|REJECT\[)", "no verdict was printed")

    def test_both_verifiers_reject_every_copy_as_expired(self) -> None:
        self.assertTrue(self.copies, f"no fixture under {FIXTURES} expects ACCEPT and carries exp")
        for verifier in COMMANDS:
            verdicts = observed_verdicts(self.output(verifier)[0])
            for name, (exp, clock) in self.moved.items():
                with self.subTest(verifier=verifier, copy=name):
                    observed = verdicts.get(name, "(not reported)")
                    self.assertTrue(
                        observed.startswith(f"REJECT[{self.category}: "),
                        f"expected a reject with {self.category} at clock {clock}, past exp {exp}; observed: {observed}",
                    )


if __name__ == "__main__":
    unittest.main()
