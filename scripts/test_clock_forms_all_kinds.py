#!/usr/bin/env python3
"""Tests that the clock checks pinned for a compact CGT hold for every valid fixture of every token kind.

The fixture set pins how a verifier treats its clock only for a compact CGT,
one fixture for each form of verifierState.clockNumericDate:

  - cgt-compact-clock-absent.json: no clock;
  - cgt-compact-clock-fraction.json: a clock with a non-zero fraction;
  - cgt-compact-clock-unsafe-integer.json: a clock outside the safe integers;
  - cgt-compact-expired-clock-zero-fraction.json: a clock written with a zero
    fraction, which is read as that integer.

For each file in fixtures/ that expects ACCEPT, whatever its token kind and
serialization, these tests write one copy per form to a temporary folder. Only
the clock differs in a copy: it is removed, given the fraction the fraction
fixture's clock has, replaced by the unsafe-integer fixture's clock, or written
with a zero fraction. One more copy keeps the integer clock, as the control.
They run each verifier over that folder and check that it observes

  - for the first three forms, the verdict and the reject category the CGT
    fixture of that form pins;
  - for the control, ACCEPT, and for the zero fraction, the control's verdict.

`expected` is not changed in a copy, so the verifiers report a copy they reject
as a FAIL; what is read here is the verdict they observed. The verdicts and
categories are read from the CGT fixtures when the tests run, not written here.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_clock_forms_all_kinds.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import copy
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

FIXTURES = REPO_ROOT / "fixtures"
MAX_SAFE_INTEGER = 2**53 - 1

# The clock forms, each with the compact CGT fixture that pins it.
ABSENT = "clock-absent"
FRACTION = "clock-fraction"
UNSAFE_INTEGER = "clock-unsafe-integer"
ZERO_FRACTION = "clock-zero-fraction"
PINNED_BY = {
    ABSENT: "cgt-compact-clock-absent.json",
    FRACTION: "cgt-compact-clock-fraction.json",
    UNSAFE_INTEGER: "cgt-compact-clock-unsafe-integer.json",
    ZERO_FRACTION: "cgt-compact-expired-clock-zero-fraction.json",
}
DEFECTS = (ABSENT, FRACTION, UNSAFE_INTEGER)
# The control: the fixture with its clock as an integer.
INTEGER = "clock-integer"
FORMS = (INTEGER, *PINNED_BY)

# The verdict and reject category at the start of what a verifier observed.
OBSERVED_RE = re.compile(r"(ACCEPT)$|(REJECT)\[([A-Z0-9_]+): ")


def load_fixture(path: Path) -> dict:
    return json.loads(path.read_bytes().decode("utf-8"))


def clock_of(fixture: dict) -> object:
    """The clock of `fixture`, or None when it has none."""
    return fixture["verifierState"].get("clockNumericDate")


def with_clock_form(name: str, fixture: dict, form: str, pinned: dict[str, dict]) -> dict:
    """A copy of the fixture file `name` in which only the clock differs, put in `form`.

    The defects are taken from the clocks of the CGT fixtures in `pinned`.
    """
    clock = clock_of(fixture)
    if isinstance(clock, bool) or not isinstance(clock, (int, float)) or clock != int(clock):
        raise ValueError(f"{name}: the clock is not a whole number: {clock!r}")
    changed = copy.deepcopy(fixture)
    state = changed["verifierState"]
    if form == ABSENT:
        del state["clockNumericDate"]
    elif form == FRACTION:
        state["clockNumericDate"] = int(clock) + clock_of(pinned[FRACTION]) % 1
    elif form == UNSAFE_INTEGER:
        state["clockNumericDate"] = clock_of(pinned[UNSAFE_INTEGER])
    elif form == ZERO_FRACTION:
        state["clockNumericDate"] = float(clock)  # json.dumps writes it with ".0"
    elif form == INTEGER:
        state["clockNumericDate"] = int(clock)
    else:
        raise ValueError(f"unknown clock form: {form}")
    return changed


def copy_name(name: str, form: str) -> str:
    """The file name of the copy of the fixture file `name` with its clock in `form`."""
    return f"{name.removesuffix('.json')}.{form}.json"


def verdict_of(observed: str) -> tuple[str | None, str | None]:
    """(verdict, reject category) from what a verifier says it observed; (None, None) without a verdict."""
    match = OBSERVED_RE.match(observed)
    return (match[1] or match[2], match[3]) if match else (None, None)


class ClockFormsAllKindsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pinned = {form: load_fixture(FIXTURES / name) for form, name in PINNED_BY.items()}
        # Each fixture that expects ACCEPT, by file name.
        cls.accepted: dict[str, dict] = {}
        for path in sorted(FIXTURES.glob("*.json")):
            fixture = load_fixture(path)
            if fixture["expected"]["verifyResult"].upper() == "ACCEPT":
                cls.accepted[path.name] = fixture
        # What each verifier observed for each copy, by verifier and file name.
        cls.observed: dict[str, dict[str, str]] = {}
        cls.output: dict[str, str] = {}
        with tempfile.TemporaryDirectory() as tmp:
            for name, fixture in cls.accepted.items():
                for form in FORMS:
                    text = json.dumps(with_clock_form(name, fixture, form, cls.pinned), indent=2) + "\n"
                    (Path(tmp) / copy_name(name, form)).write_bytes(text.encode("utf-8"))
            for verifier, command in expiry.COMMANDS.items():
                run = subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                stdout, stderr = (out.decode("utf-8", "replace") for out in (run.stdout, run.stderr))
                cls.observed[verifier] = expiry.observed_verdicts(stdout)
                cls.output[verifier] = f"exit {run.returncode}\nstdout:\n{stdout[-2000:]}\nstderr:\n{stderr[-2000:]}"

    def setUp(self) -> None:
        # In setUp, so that no test here can pass without a fixture to judge.
        self.assertTrue(self.accepted, f"no fixture under {FIXTURES} expects ACCEPT")

    def assert_observed(self, name: str, form: str, want: tuple[str | None, str | None], why: str) -> None:
        """Assert that both verifiers observed `want`, (verdict, category), for the copy of `name` in `form`."""
        observed = {
            verifier: verdicts.get(copy_name(name, form), "(not reported)")
            for verifier, verdicts in self.observed.items()
        }
        fixture = self.accepted[name]
        for verifier, text in observed.items():
            with self.subTest(verifier=verifier, fixture=name, form=form):
                self.assertEqual(
                    verdict_of(text),
                    want,
                    f"{name} ({fixture['fixtureType']}, {fixture['tokenForm']} form) with {form}: "
                    f"the {verifier} verifier does not give {why}; observed: {observed}",
                )

    def test_the_cgt_fixtures_carry_the_clock_forms(self) -> None:
        # The copies take their defects from these clocks, so a fixture that no
        # longer carried its form would leave a copy without the defect.
        self.assertNotIn("clockNumericDate", self.pinned[ABSENT]["verifierState"], PINNED_BY[ABSENT])
        self.assertNotEqual(clock_of(self.pinned[FRACTION]) % 1, 0, PINNED_BY[FRACTION])
        unsafe = clock_of(self.pinned[UNSAFE_INTEGER])
        self.assertIs(type(unsafe), int, PINNED_BY[UNSAFE_INTEGER])
        self.assertGreater(abs(unsafe), MAX_SAFE_INTEGER, PINNED_BY[UNSAFE_INTEGER])
        zero = clock_of(self.pinned[ZERO_FRACTION])
        self.assertIs(type(zero), float, PINNED_BY[ZERO_FRACTION])
        self.assertTrue(zero.is_integer(), PINNED_BY[ZERO_FRACTION])
        for form in DEFECTS:
            expected = self.pinned[form]["expected"]
            self.assertEqual(expected["verifyResult"], "REJECT", PINNED_BY[form])
            self.assertTrue(expected.get("rejectCategory"), PINNED_BY[form])

    def test_each_verifier_reports_every_copy(self) -> None:
        copies = sorted(copy_name(name, form) for name in self.accepted for form in FORMS)
        self.assertEqual(sorted(expiry.COMMANDS), ["node", "python"])
        for verifier, observed in self.observed.items():
            with self.subTest(verifier=verifier):
                self.assertEqual(sorted(observed), copies, self.output[verifier])

    def test_a_defective_clock_gets_the_verdict_the_cgt_fixture_pins(self) -> None:
        for form in DEFECTS:
            expected = self.pinned[form]["expected"]
            want = (expected["verifyResult"], expected["rejectCategory"])
            for name in self.accepted:
                self.assert_observed(name, form, want, f"{want[0]} {want[1]}, which {PINNED_BY[form]} pins")

    def test_a_zero_fraction_clock_gets_the_verdict_of_the_integer_clock(self) -> None:
        for name in self.accepted:
            self.assert_observed(name, INTEGER, ("ACCEPT", None), "the verdict the fixture expects")
            self.assert_observed(name, ZERO_FRACTION, ("ACCEPT", None), "the verdict of the integer clock")

    def test_the_zero_fraction_is_written_in_the_copy(self) -> None:
        for name, fixture in self.accepted.items():
            with self.subTest(fixture=name, form=ZERO_FRACTION):
                text = json.dumps(with_clock_form(name, fixture, ZERO_FRACTION, self.pinned), indent=2)
                self.assertRegex(text, r'"clockNumericDate": -?\d+\.0[,\n]', f"{name} with {ZERO_FRACTION}")


if __name__ == "__main__":
    unittest.main()
