#!/usr/bin/env python3
"""Tests that both reference verifiers report FAIL for every fixture once its expected verdict is flipped.

Each verifier works out its verdict from the token and the verifier state, and
only then compares it with the fixture's `expected`. A code path that passed a
vector whatever it observed, or that read the verdict from `expected`, would
pass every committed fixture and go unseen. These tests copy every file in
fixtures/ into a temporary folder with nothing changed but `expected`, which
says the opposite of what the fixture pins, and run each verifier over the
folder:

  - test_accept_flipped_to_reject: every fixture that expects ACCEPT, expecting
    a REJECT. The fixture format (schemas/fixture.schema.json) asks a REJECT for
    a reject category and for text the reason contains, so the copy carries the
    category EXPIRED, which the schema's description of `rejectCategory` names
    and a committed fixture pins, and the text "expired";
  - test_reject_flipped_to_accept: every fixture that expects REJECT, expecting
    an ACCEPT, with the reject category and the reason text removed as the
    format requires of an ACCEPT.

For both verifiers, every file of the folder is reported as FAIL and none as
PASS, the summary line counts 0 pass and as many fail as there are files in the
folder, and the exit code is not 0. Each entry also shows the flipped verdict as
expected and the verdict the committed fixture pins as observed, so a FAIL comes
from the verifier's own verdict and not from a file it could not read. Every
copy validates against the fixture schema, so it fails as a well-formed fixture.

A test fails, rather than passes with nothing verified, when no fixture expects
the verdict it flips.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) and jsonschema installed for the
interpreter that runs them, node on PATH and the Node dependency installed
(`npm install`). They fail, rather than skip, without them.

Usage:
    python3 scripts/test_expected_verdict_flipped.py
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

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
SCHEMA = REPO_ROOT / "schemas" / "fixture.schema.json"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}

ACCEPT = "ACCEPT"
REJECT = "REJECT"
# What a copy flipped to REJECT expects: a category the format lists, and the
# text a committed fixture with that category pins for the reason.
FLIPPED_REJECT = {"verifyResult": REJECT, "rejectCategory": "EXPIRED", "reasonContains": "expired"}
FLIPPED_ACCEPT = {"verifyResult": ACCEPT}

ENTRY_RE = re.compile(r"^(PASS|FAIL)  (.+\.json)  (.*)$")
SUMMARY_RE = re.compile(r"^summary: (\d+) pass, (\d+) fail \((\d+) fixtures\)$")
EXPECTED_PREFIX = "       expected: "
OBSERVED_PREFIX = "       observed: "
# What an uncaught error leaves in the output: Python's traceback header, a
# frame of a Node stack ("    at main (file:///...)") and the "Node.js v..."
# line Node prints after an uncaught error.
UNCAUGHT_RE = re.compile(r"^Traceback \(most recent call last\)|^\s+at \S|^Node\.js v\d", re.MULTILINE)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def with_expected(fixture: dict, expected: dict) -> dict:
    """A copy of `fixture` in which only `expected` differs."""
    flipped = copy.deepcopy(fixture)
    flipped["expected"] = dict(expected)
    return flipped


def entries(stdout: str) -> dict[str, dict[str, str]]:
    """What a verifier printed for each file, by file name.

    Each has the `status` (PASS or FAIL) and the `rest` of the line that
    reports the file, and the `expected` and `observed` lines under it when the
    verifier printed them (it prints neither for a load or a verify error).
    """
    found: dict[str, dict[str, str]] = {}
    current = None
    for line in stdout.splitlines():
        entry = ENTRY_RE.match(line)
        if entry:
            current = {"status": entry[1], "rest": entry[3]}
            found[Path(entry[2]).name] = current
        elif current is not None and line.startswith(EXPECTED_PREFIX):
            current["expected"] = line.removeprefix(EXPECTED_PREFIX)
        elif current is not None and line.startswith(OBSERVED_PREFIX):
            current["observed"] = line.removeprefix(OBSERVED_PREFIX)
    return found


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-3000:]}\nstderr:\n{run.stderr[-2000:]}"


class ExpectedVerdictFlippedTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = load(SCHEMA)
        cls.validator = Draft202012Validator(cls.schema)
        cls.committed = {path.name: path.read_bytes() for path in sorted(FIXTURES.glob("*.json"))}
        cls.fixtures = {name: json.loads(data.decode("utf-8")) for name, data in cls.committed.items()}

    def fixtures_expecting(self, verdict: str) -> dict[str, dict]:
        """The committed fixtures that expect `verdict`, by file name; there must be one."""
        self.assertTrue(self.fixtures, f"no fixture under {FIXTURES}")
        for name, fixture in self.fixtures.items():
            # A fixture with another verdict would be flipped by neither test.
            self.assertIn(fixture["expected"]["verifyResult"], (ACCEPT, REJECT), f"fixtures/{name}")
        chosen = {
            name: fixture for name, fixture in self.fixtures.items() if fixture["expected"]["verifyResult"] == verdict
        }
        self.assertTrue(chosen, f"no fixture under {FIXTURES} expects {verdict}, so nothing would be verified")
        return chosen

    def assert_every_flipped_copy_fails(self, flipped: dict[str, dict], observed_of) -> None:
        """Both verifiers report FAIL for every file of a folder holding `flipped`.

        `flipped` maps a file name to the copy to write. `observed_of` gives,
        for a file name, a check of the verdict a verifier observed for it:
        a function from the observed text to whether it is the one the
        committed fixture pins.
        """
        self.assertTrue(flipped, "the folder would be empty, so nothing would be verified")
        for name, fixture in flipped.items():
            with self.subTest(fixture=name, check="copy"):
                original = self.fixtures[name]
                self.assertNotEqual(fixture["expected"]["verifyResult"], original["expected"]["verifyResult"])
                self.assertEqual(
                    {key: value for key, value in fixture.items() if key != "expected"},
                    {key: value for key, value in original.items() if key != "expected"},
                    "more than the expected verdict changed",
                )
                found = [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in self.validator.iter_errors(fixture)]
                self.assertEqual(found, [], "the flipped copy is not a well-formed fixture")

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.assertNotEqual(folder.resolve(), FIXTURES.resolve())
            self.assertNotIn(FIXTURES.resolve(), folder.resolve().parents)
            for name, fixture in flipped.items():
                (folder / name).write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
            files = sorted(path.name for path in folder.iterdir())
            self.assertEqual(files, sorted(flipped))
            self.assertGreater(len(files), 0, "the folder is empty, so nothing would be verified")
            runs = {
                verifier: subprocess.run(
                    [*command, tmp], cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8", timeout=300
                )
                for verifier, command in COMMANDS.items()
            }

        self.assertEqual(sorted(runs), ["node", "python"])
        for verifier, run in runs.items():
            reported = entries(run.stdout)
            with self.subTest(verifier=verifier, check="no crash"):
                self.assertIsNone(UNCAUGHT_RE.search(run.stdout + "\n" + run.stderr), report(run))
                self.assertEqual(run.stderr, "", report(run))
            with self.subTest(verifier=verifier, check="every file reported"):
                self.assertEqual(sorted(reported), files, report(run))
            with self.subTest(verifier=verifier, check="no PASS"):
                passed = [line for line in run.stdout.splitlines() if line.startswith("PASS")]
                self.assertEqual(passed, [], f"a flipped vector was reported as PASS\n{report(run)}")
            for name in files:
                with self.subTest(verifier=verifier, fixture=name):
                    entry = reported.get(name)
                    self.assertIsNotNone(entry, f"fixtures/{name} flipped was not reported\n{report(run)}")
                    self.assertEqual(
                        entry["status"],
                        "FAIL",
                        f"fixtures/{name} with its expected verdict flipped was reported as {entry['status']}: {entry}",
                    )
                    # The verifier reached a verdict of its own, the one the
                    # committed fixture pins, and failed the copy for it.
                    self.assertEqual(entry["rest"], f"[{flipped[name]['fixtureType']}]", entry)
                    expected = flipped[name]["expected"]
                    wanted = expected["verifyResult"]
                    if "rejectCategory" in expected:
                        wanted += f" [{expected['rejectCategory']}]"
                    self.assertEqual(entry.get("expected"), wanted, entry)
                    self.assertIn("observed", entry, "the verifier reported no observed verdict")
                    self.assertTrue(observed_of(name)(entry["observed"]), f"observed: {entry['observed']}")
            with self.subTest(verifier=verifier, check="summary"):
                summaries = [line for line in run.stdout.splitlines() if SUMMARY_RE.match(line)]
                self.assertEqual(summaries, [f"summary: 0 pass, {len(files)} fail ({len(files)} fixtures)"], report(run))
                self.assertEqual(run.stdout.splitlines()[-1:], summaries, report(run))
            with self.subTest(verifier=verifier, check="exit status"):
                self.assertNotEqual(run.returncode, 0, f"exit 0 with every vector failing\n{report(run)}")
                # A negative status is a signal, not the verifier's own verdict.
                self.assertGreater(run.returncode, 0, report(run))

        for name, data in self.committed.items():
            self.assertEqual((FIXTURES / name).read_bytes(), data, f"the test changed fixtures/{name}")
        self.assertEqual(sorted(path.name for path in FIXTURES.glob("*.json")), sorted(self.committed))

    def test_accept_flipped_to_reject(self) -> None:
        accepted = self.fixtures_expecting(ACCEPT)
        # The category is one the format lists and a committed fixture pins.
        category = FLIPPED_REJECT["rejectCategory"]
        described = self.schema["$defs"]["expected"]["oneOf"][1]["properties"]["rejectCategory"]["description"]
        self.assertIn(f"`{category}`", described)
        self.assertIn(
            (category, FLIPPED_REJECT["reasonContains"]),
            {
                (fixture["expected"].get("rejectCategory"), fixture["expected"].get("reasonContains"))
                for fixture in self.fixtures.values()
            },
            f"no committed fixture pins {category}",
        )
        flipped = {name: with_expected(fixture, FLIPPED_REJECT) for name, fixture in accepted.items()}
        self.assertEqual(len(flipped), len(accepted))
        self.assert_every_flipped_copy_fails(flipped, lambda name: lambda observed: observed == ACCEPT)

    def test_reject_flipped_to_accept(self) -> None:
        rejected = self.fixtures_expecting(REJECT)
        flipped = {name: with_expected(fixture, FLIPPED_ACCEPT) for name, fixture in rejected.items()}
        self.assertEqual(len(flipped), len(rejected))

        def observed_of(name: str):
            category = rejected[name]["expected"]["rejectCategory"]
            return lambda observed: observed.startswith(f"REJECT[{category}: ")

        self.assert_every_flipped_copy_fails(flipped, observed_of)


if __name__ == "__main__":
    unittest.main()
