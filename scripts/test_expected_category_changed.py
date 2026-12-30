#!/usr/bin/env python3
"""Tests that both reference verifiers report FAIL for every must-reject fixture once its expected reject category is changed.

A conforming verifier must match the reject category of a must-reject fixture,
not only its REJECT. A verifier that compared ACCEPT against REJECT and no
more would pass every committed fixture, and would also fail every fixture
whose verdict is flipped (scripts/test_expected_verdict_flipped.py), so neither
shows that the category is compared. These tests copy every fixture that
expects REJECT into a temporary folder:

  - test_changed_category_fails: with `expected.rejectCategory` set to another
    category, the one after the fixture's own in the list docs/scope.md gives
    (the first one after the last). Each verifier runs over each copy alone, so
    the exit code is that fixture's: it reports the copy as FAIL and exits 1.
    `verifyResult` and `reasonContains` are kept, and the verifier is shown to
    observe the REJECT, the category and the reason text the committed fixture
    pins, so the changed category is the only thing left to fail the copy;
  - test_unchanged_copy_passes: the control, with nothing changed, written the
    same way. Each verifier reports every copy as PASS and exits 0, so a FAIL
    in the other test does not come from the copying.

A test fails, rather than passes with nothing verified, when no fixture expects
REJECT, when one that does carries no reject category, or when a category is
not in the list docs/scope.md gives.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_expected_category_changed.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
SCOPE = REPO_ROOT / "docs" / "scope.md"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
# Verifier processes run at the same time: one for each changed copy is too
# slow one after the other.
WORKERS = min(8, os.cpu_count() or 1)

# The parenthesis of docs/scope.md that lists the reject categories.
CATEGORY_LIST_RE = re.compile(r"Expected outcomes pin the reject category\s+\(([^()]*)\)")
CATEGORY_RE = re.compile(r"`([A-Z][A-Z0-9_]*)`")
ENTRY_RE = re.compile(r"^(PASS|FAIL)  (.+\.json)  (.*)$", re.MULTILINE)


def documented_categories() -> list[str]:
    """The reject categories docs/scope.md lists, in its order."""
    lists = CATEGORY_LIST_RE.findall(SCOPE.read_text(encoding="utf-8"))
    if len(lists) != 1:
        raise AssertionError(f"docs/scope.md lists the reject categories {len(lists)} times, expected 1")
    return CATEGORY_RE.findall(lists[0])


def with_category(fixture: dict, category: str) -> dict:
    """A copy of `fixture` in which only `expected.rejectCategory` differs."""
    changed = copy.deepcopy(fixture)
    changed["expected"]["rejectCategory"] = category
    return changed


def write_copy(folder: Path, name: str, fixture: dict) -> Path:
    path = folder / name
    path.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
    return path


def run_verifier(verifier: str, target: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*COMMANDS[verifier], str(target)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )


def statuses(stdout: str) -> list[tuple[str, str]]:
    """The (file name, PASS or FAIL) of each file a verifier reported, by name."""
    return sorted((Path(path).name, status) for status, path, _ in ENTRY_RE.findall(stdout))


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-3000:]}\nstderr:\n{run.stderr[-2000:]}"


class ExpectedCategoryChangedTest(unittest.TestCase):
    def setUp(self) -> None:
        self.committed = {path.name: path.read_bytes() for path in sorted(FIXTURES.glob("*.json"))}
        self.addCleanup(self.assert_fixtures_untouched)
        fixtures = {name: json.loads(data.decode("utf-8")) for name, data in self.committed.items()}
        self.rejected = {
            name: fixture for name, fixture in fixtures.items() if fixture["expected"]["verifyResult"] == "REJECT"
        }
        self.assertTrue(self.rejected, f"no fixture under {FIXTURES} expects REJECT, so nothing would be verified")

        self.categories = documented_categories()
        self.assertGreater(len(self.categories), 1, "docs/scope.md lists no other category to change to")
        self.assertEqual(len(self.categories), len(set(self.categories)), "docs/scope.md lists a category twice")
        for name, fixture in self.rejected.items():
            self.assertIn(
                fixture["expected"].get("rejectCategory"),
                self.categories,
                f"fixtures/{name} pins no reject category docs/scope.md lists",
            )

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def assert_fixtures_untouched(self) -> None:
        now = {path.name: path.read_bytes() for path in sorted(FIXTURES.glob("*.json"))}
        self.assertEqual(sorted(now), sorted(self.committed), "the test added or removed a file in fixtures/")
        for name, data in self.committed.items():
            self.assertEqual(now[name], data, f"the test changed fixtures/{name}")

    def other_category(self, category: str) -> str:
        """The category after `category` in the docs/scope.md list, the first one after the last."""
        return self.categories[(self.categories.index(category) + 1) % len(self.categories)]

    def test_changed_category_fails(self) -> None:
        copies = {}
        for name, fixture in self.rejected.items():
            category = self.other_category(fixture["expected"]["rejectCategory"])
            self.assertNotEqual(category, fixture["expected"]["rejectCategory"])
            copies[name] = (category, write_copy(self.folder, name, with_category(fixture, category)))

        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            pending = {
                (verifier, name): pool.submit(run_verifier, verifier, path)
                for name, (_, path) in copies.items()
                for verifier in COMMANDS
            }
        self.assertEqual(len(pending), len(COMMANDS) * len(self.rejected))

        for (verifier, name), future in pending.items():
            pinned = self.rejected[name]["expected"]
            category = copies[name][0]
            with self.subTest(verifier=verifier, fixture=name, pinned=pinned["rejectCategory"], changed=category):
                run = future.result()
                self.assertEqual(
                    statuses(run.stdout),
                    [(name, "FAIL")],
                    f"fixtures/{name} expecting {category} was not reported as FAIL\n{report(run)}",
                )
                # 1 is the verifier's own exit for a failed fixture, not a signal.
                self.assertEqual(run.returncode, 1, report(run))
                self.assertEqual(run.stderr, "", report(run))
                self.assertIn(f"       expected: REJECT [{category}]\n", run.stdout)
                # Everything but the category still matches what the copy expects.
                observed = re.search(
                    rf"^       observed: REJECT\[{re.escape(pinned['rejectCategory'])}: (.*)\]$", run.stdout, re.MULTILINE
                )
                self.assertIsNotNone(observed, f"the pinned category was not observed\n{report(run)}")
                self.assertIn(pinned["reasonContains"].lower(), observed[1].lower())

    def test_unchanged_copy_passes(self) -> None:
        for name, fixture in self.rejected.items():
            write_copy(self.folder, name, fixture)
        for verifier in COMMANDS:
            with self.subTest(verifier=verifier):
                run = run_verifier(verifier, self.folder)
                self.assertEqual(statuses(run.stdout), [(name, "PASS") for name in sorted(self.rejected)], report(run))
                self.assertEqual(run.returncode, 0, report(run))
                self.assertEqual(run.stderr, "", report(run))


if __name__ == "__main__":
    unittest.main()
