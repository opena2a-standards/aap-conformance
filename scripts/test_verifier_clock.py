#!/usr/bin/env python3
"""Tests of the verifier clock: both reference verifiers judge it before the token.

verifierState.clockNumericDate is the verification time in whole seconds.
Both reference verifiers check it first, before the token is parsed, and
return REJECT with category CLOCK_INVALID and one reason when it is not a
safe integer: absent, null, a boolean, a string, a number with a fraction,
or an integer outside ±(2^53 - 1). A number written with a zero fraction is
read as that integer. These tests check that:

  - the four clock fixtures carry cgt-compact-expired.json's token bytes and
    keys, so of the verification inputs only the clock differs, and the
    zero-fraction fixture's bytes hold the literal 1780315501.0
    (JSON.stringify would write 1780315501, and the fixture would test the
    integer clock again), while cgt-compact-expired.json keeps its integer
    clock;
  - for each clock written as JSON text, the Python verifier loaded as a
    module and the Node verifier imported by a separate script return the
    same result from verify_fixture / verifyFixture and from
    verify_presentation / verifyPresentation: CLOCK_INVALID with one reason
    for every value that is not a safe integer, on an accepting and on a
    rejecting token, and the token's own verdict, with the clock read as an
    integer, for the bounds of the safe range and for numbers written with a
    zero fraction or an exponent;
  - the clock is judged before the token: a malformed compact token and a
    general-form token reject CLOCK_INVALID when the clock is invalid;
  - both CLIs print the same report over the clock fixtures and pass them.

The fixture tests need nothing installed. The verifier tests need the Python
verifier's dependencies (verifiers/python/requirements.txt) installed for the
interpreter that runs them, node on PATH and the Node dependency installed
(`npm install`), and are skipped without them.

Usage:
    python3 scripts/test_verifier_clock.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import copy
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
VERIFY = REPO_ROOT / "verifiers" / "python" / "verify.py"
NODE_VERIFY = REPO_ROOT / "verifiers" / "node" / "verify.mjs"
NODE = shutil.which("node")
NODE_DEPENDENCY = REPO_ROOT / "node_modules" / "@noble" / "post-quantum" / "package.json"
MISSING = [name for name in ("cryptography", "dilithium_py") if importlib.util.find_spec(name) is None]
MODULE_NAME = "aap_conformance_python_verifier_clock"

CONTROL = "cgt-compact-expired"
ZERO_FRACTION = "cgt-compact-expired-clock-zero-fraction"
# The clock fixtures: name -> (the clock as written in the file, or None when
# the fixture has no clock, and the reject category it pins).
CLOCK_FIXTURES = {
    ZERO_FRACTION: ("1780315501.0", "EXPIRED"),
    "cgt-compact-clock-fraction": ("1780315501.5", "CLOCK_INVALID"),
    "cgt-compact-clock-absent": (None, "CLOCK_INVALID"),
    "cgt-compact-clock-unsafe-integer": ("9007199254740992", "CLOCK_INVALID"),
}

# Not JSON text: the case that removes the clock member.
ABSENT = "absent"
# Clocks, as JSON text, that are not a safe integer. JSON.parse has no NaN;
# the consumer script names it.
INVALID_CLOCKS = (
    ABSENT,
    "null",
    "true",
    "false",
    '"1780315501"',
    "1780315501.5",
    "-0.5",
    "9007199254740992",
    "-9007199254740992",
    "9007199254740992.0",
    "100000000000000000001",
    "1e400",
    "NaN",
    "[1780315501]",
    "{}",
)
# Safe-integer clocks, as JSON text, with the result each gives on
# cgt-compact-expired's token (exp 1780315500); the reason shows the clock as
# the integer it was read as.
EXPIRED_REASON = "token expired (exp 1780315500 <= clock {})"
JUDGED_CLOCKS = {
    "1780315501": (False, "EXPIRED", EXPIRED_REASON.format(1780315501)),
    "1780315501.0": (False, "EXPIRED", EXPIRED_REASON.format(1780315501)),
    "1.780315501e9": (False, "EXPIRED", EXPIRED_REASON.format(1780315501)),
    "1780315500": (False, "EXPIRED", EXPIRED_REASON.format(1780315500)),
    "9007199254740991": (False, "EXPIRED", EXPIRED_REASON.format(9007199254740991)),
    "9007199254740991.0": (False, "EXPIRED", EXPIRED_REASON.format(9007199254740991)),
    "1780315499": (True, None, ""),
    "0": (True, None, ""),
    "-0.0": (True, None, ""),
    "-9007199254740991": (True, None, ""),
}

# A script that imports the Node verifier as another program would. Its
# arguments are the module URL, a fixture path and a JSON array of clocks
# (JSON text, or ABSENT); it prints one result line per clock.
CONSUMER = r"""
const [moduleUrl, path, clocks] = process.argv.slice(2);
const verifier = await import(moduleUrl);
const { readFileSync } = await import("node:fs");
const named = new Map([["NaN", NaN]]);
const outcome = (run) => {
  try {
    return run();
  } catch (err) {
    return { threw: `${err?.name}: ${err?.message}` };
  }
};
for (const clock of JSON.parse(clocks)) {
  const input = JSON.parse(readFileSync(path, "utf8"));
  if (clock === "absent") delete input.verifierState.clockNumericDate;
  else input.verifierState.clockNumericDate = named.has(clock) ? named.get(clock) : JSON.parse(clock);
  const fixture = outcome(() => verifier.verifyFixture(input));
  const presentation = outcome(() => verifier.verifyPresentation(input, new Map()));
  console.log(JSON.stringify({ clock, fixture, presentation }));
}
"""


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def with_clock(fixture: dict, clock: str) -> dict:
    """A copy of `fixture` whose clock is the JSON text `clock`, or no clock for ABSENT."""
    data = copy.deepcopy(fixture)
    state = data.setdefault("verifierState", {})
    state.pop("clockNumericDate", None)
    if clock != ABSENT:
        state["clockNumericDate"] = json.loads(clock)
    return data


def report(proc: subprocess.CompletedProcess[str]) -> str:
    return f"exit {proc.returncode}\nstdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-2000:]}"


class ClockFixtureTest(unittest.TestCase):
    def test_clock_fixtures_carry_the_expired_fixtures_token_and_keys(self) -> None:
        control = load_fixture(CONTROL)
        control_state = dict(control["verifierState"])
        del control_state["clockNumericDate"]
        for name, (written, category) in CLOCK_FIXTURES.items():
            with self.subTest(fixture=name):
                fixture = load_fixture(name)
                state = dict(fixture["verifierState"])
                clock = state.pop("clockNumericDate", ABSENT)
                self.assertEqual(fixture["token"], control["token"])
                self.assertEqual(state, control_state)
                for member in ("fixtureType", "tokenForm", "schemaValid", "headerSchemaValid"):
                    self.assertEqual(fixture[member], control[member], member)
                self.assertEqual(sorted(fixture), sorted(control))
                if written is None:
                    self.assertIs(clock, ABSENT)
                else:
                    loaded = json.loads(written)
                    self.assertEqual((type(clock), clock), (type(loaded), loaded))
                self.assertEqual(fixture["expected"]["verifyResult"], "REJECT")
                self.assertEqual(fixture["expected"]["rejectCategory"], category)

    def test_zero_fraction_fixture_bytes_hold_the_literal(self) -> None:
        # The fixture's description names 1780315501.0 as well, so the literal is
        # matched where it is the clock's value; JSON.stringify writes 1780315501.
        data = (FIXTURES / f"{ZERO_FRACTION}.json").read_bytes()
        self.assertRegex(data, rb'"clockNumericDate": 1780315501\.0[,\n]')
        clock = json.loads(data)["verifierState"]["clockNumericDate"]
        self.assertIsInstance(clock, float)
        self.assertEqual(clock, 1780315501)

    def test_expired_fixture_keeps_its_integer_clock(self) -> None:
        data = (FIXTURES / f"{CONTROL}.json").read_bytes()
        self.assertRegex(data, rb'"clockNumericDate": 1780315501[,\n]')
        self.assertEqual(json.loads(data)["expected"]["rejectCategory"], "EXPIRED")


@unittest.skipIf(MISSING, f"the Python verifier's dependencies are not installed: {', '.join(MISSING)}")
@unittest.skipUnless(NODE, "node is not on PATH")
@unittest.skipUnless(NODE_DEPENDENCY.is_file(), "the Node dependency is not installed; run npm install")
class ClockVerdictTest(unittest.TestCase):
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

    def python_results(self, fixture: dict, clocks: tuple[str, ...]) -> list[dict]:
        def outcome(run) -> dict:
            try:
                result = run()
            except Exception as exc:  # reported, so a raise fails the comparison
                return {"threw": f"{type(exc).__name__}: {exc}"}
            return {"accepted": result.accepted, "category": result.category, "reason": result.reason}

        results = []
        for clock in clocks:
            data = with_clock(fixture, clock)
            results.append(
                {
                    "clock": clock,
                    "fixture": outcome(lambda: self.verifier.verify_fixture(copy.deepcopy(data))),
                    "presentation": outcome(lambda: self.verifier.verify_presentation(copy.deepcopy(data), {})),
                }
            )
        return results

    def node_results(self, path: Path, clocks: tuple[str, ...]) -> list[dict]:
        proc = subprocess.run(
            [NODE, str(self.consumer), NODE_VERIFY.as_uri(), str(path), json.dumps(list(clocks))],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=300,
        )
        self.assertEqual(proc.returncode, 0, report(proc))
        results = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r["clock"] for r in results], list(clocks), report(proc))
        return results

    def both(self, path: Path, clocks: tuple[str, ...]) -> list[tuple[dict, dict]]:
        """(Python result, Node result) for each clock on the fixture at `path`."""
        fixture = json.loads(path.read_text(encoding="utf-8"))
        return list(zip(self.python_results(fixture, clocks), self.node_results(path, clocks)))

    def assert_clock_invalid(self, path: Path, clocks: tuple[str, ...]) -> set[str]:
        """Assert both verifiers reject every clock CLOCK_INVALID; return the reasons seen."""
        reasons = set()
        for py, node in self.both(path, clocks):
            with self.subTest(fixture=path.name, clock=py["clock"]):
                self.assertEqual(py, node, "the two verifiers differ")
                for entry in ("fixture", "presentation"):
                    result = py[entry]
                    self.assertEqual(
                        (result.get("accepted"), result.get("category")), (False, "CLOCK_INVALID"), f"{entry}: {result}"
                    )
                    self.assertIn("clock", result["reason"])
                    reasons.add(result["reason"])
        return reasons

    def test_a_clock_that_is_not_a_safe_integer_is_clock_invalid_in_both(self) -> None:
        reasons = set()
        for name in (CONTROL, "cgt-compact-valid"):
            reasons |= self.assert_clock_invalid(FIXTURES / f"{name}.json", INVALID_CLOCKS)
        self.assertEqual(len(reasons), 1, f"more than one reason: {sorted(reasons)}")

    def test_a_safe_integer_clock_is_judged_as_that_integer_in_both(self) -> None:
        clocks = tuple(JUDGED_CLOCKS)
        for py, node in self.both(FIXTURES / f"{CONTROL}.json", clocks):
            with self.subTest(clock=py["clock"]):
                self.assertEqual(py, node, "the two verifiers differ")
                accepted, category, reason = JUDGED_CLOCKS[py["clock"]]
                want = {"accepted": accepted, "category": category, "reason": reason}
                self.assertEqual(py["fixture"], want)
                self.assertEqual(py["presentation"], want)

    def test_the_clock_is_judged_before_the_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            malformed = Path(tmp) / "malformed-token.json"
            fixture = load_fixture("cgt-compact-valid")
            fixture["token"] = "not-a-jwt"
            malformed.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
            (py, node), = self.both(malformed, ("1780315230",))
            self.assertEqual(py, node)
            self.assertEqual(py["fixture"]["category"], "MALFORMED_TOKEN", py)
            self.assert_clock_invalid(malformed, (ABSENT, "1780315230.5", '"1780315230"'))
        general = FIXTURES / "cgt-general-valid.json"
        (py, node), = self.both(general, ("1780315230",))
        self.assertEqual((py, py["fixture"]["accepted"]), (node, True))
        self.assert_clock_invalid(general, (ABSENT, "1780315230.5"))

    def test_both_clis_print_the_same_report_and_pass_the_clock_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name in (CONTROL, *CLOCK_FIXTURES):
                shutil.copyfile(FIXTURES / f"{name}.json", Path(tmp) / f"{name}.json")
            python = subprocess.run(
                [sys.executable, str(VERIFY), tmp], capture_output=True, text=True, encoding="utf-8", timeout=300
            )
            node = subprocess.run(
                [NODE, str(NODE_VERIFY), tmp], capture_output=True, text=True, encoding="utf-8", timeout=300
            )
        n = 1 + len(CLOCK_FIXTURES)
        for name, proc in (("python", python), ("node", node)):
            self.assertEqual(proc.stdout.splitlines()[-1:], [f"summary: {n} pass, 0 fail ({n} fixtures)"], f"{name}\n{report(proc)}")
            self.assertEqual(proc.returncode, 0, f"{name}\n{report(proc)}")
        self.assertEqual(python.stdout, node.stdout)
        self.assertEqual(len(re.findall(r"observed: REJECT\[CLOCK_INVALID: ", python.stdout)), 3, python.stdout)


if __name__ == "__main__":
    unittest.main()
