#!/usr/bin/env python3
"""Tests that both reference verifiers exit nonzero when a fixture file is unreadable or lacks its verdict or token.

A user who copies the fixture set and ends up with a damaged file must not get a
green run. A verifier that skipped a file it could not read, or a vector it
could not judge, would report a pass over fewer vectors than the set holds.
scripts/test_verifier_exit_status.py covers a vector that fails (an altered
signature) and a folder with no fixture in it (empty, without a .json file,
missing). These tests take what it leaves: a damaged file inside an otherwise
good folder. Each folder they build holds an untouched copy of
fixtures/ait-compact-valid.json, which expects ACCEPT, and one damaged file:

  - a .json file that is not a fixture (test_file_not_json):
      - first-half: the first half of a real fixture's bytes, which is not JSON;
      - json-array: the JSON array [], which is JSON and not an object;
  - a copy of an accepted fixture without its `expected` member
    (test_fixture_without_expected);
  - a copy of an accepted fixture with neither `token` nor `tokenGeneral`
    (test_fixture_without_token).

The damaged copies are made from fixtures/cgt-compact-valid.json, which carries
its token in `token`, and from fixtures/cgt-general-valid.json, which carries it
in `tokenGeneral`, one folder for each. Both verifiers
(verifiers/node/verify.mjs and verifiers/python/verify.py) are run over each
folder and must not exit 0.

Each test has a control: a folder holding only the untouched fixture, over which
both verifiers exit 0. So a nonzero exit comes from the damaged file, and not
from the folder, the copying or a verifier that cannot run.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_unreadable_fixture_file.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
# The fixture each folder holds untouched.
UNTOUCHED_FIXTURE = FIXTURES / "ait-compact-valid.json"
# The accepted fixtures the damaged files are made from: one with a `token`, one with a `tokenGeneral`.
DAMAGED_FROM = (FIXTURES / "cgt-compact-valid.json", FIXTURES / "cgt-general-valid.json")
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-2000:]}\nstderr:\n{run.stderr[-2000:]}"


def is_json(data: bytes) -> bool:
    try:
        json.loads(data.decode("utf-8"))
    except ValueError:
        return False
    return True


class UnreadableFixtureFileTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.untouched = UNTOUCHED_FIXTURE.read_bytes()
        # The fixtures the damaged files are made from, by file name.
        cls.sources: dict[str, dict] = {
            path.name: json.loads(path.read_text(encoding="utf-8")) for path in DAMAGED_FROM
        }

    def setUp(self) -> None:
        for path in (UNTOUCHED_FIXTURE, *DAMAGED_FROM):
            fixture = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(fixture["expected"]["verifyResult"], "ACCEPT", f"{path.name} is not an accepted fixture")
        carried = [
            [member for member in ("token", "tokenGeneral") if member in fixture] for fixture in self.sources.values()
        ]
        self.assertEqual(carried, [["token"], ["tokenGeneral"]], "the damaged copies do not cover both token members")

    def run_verifiers(self, folder: Path) -> dict[str, subprocess.CompletedProcess[str]]:
        """Each verifier's run over `folder`, by the verifier's name."""
        return {
            verifier: subprocess.run(
                [*command, str(folder)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
            )
            for verifier, command in COMMANDS.items()
        }

    def check_exit_nonzero(self, damaged: dict[str, bytes]) -> None:
        """Runs both verifiers over a folder for each damaged file and checks that neither exits 0.

        `damaged` maps a file name to that file's bytes. Each gets a folder of
        its own, next to the untouched fixture. One more folder holds the
        untouched fixture alone and is the control.
        """
        self.assertTrue(damaged, "no damaged file to run over")
        self.assertNotIn(UNTOUCHED_FIXTURE.name, damaged, "a damaged file would replace the untouched fixture")
        with tempfile.TemporaryDirectory() as tmp:
            control = Path(tmp) / "control"
            control.mkdir()
            (control / UNTOUCHED_FIXTURE.name).write_bytes(self.untouched)
            self.assertEqual([path.name for path in control.iterdir()], [UNTOUCHED_FIXTURE.name])
            control_runs = self.run_verifiers(control)

            runs: dict[str, dict[str, subprocess.CompletedProcess[str]]] = {}
            for index, (name, data) in enumerate(damaged.items()):
                folder = Path(tmp) / f"damaged-{index}"
                folder.mkdir()
                (folder / UNTOUCHED_FIXTURE.name).write_bytes(self.untouched)
                (folder / name).write_bytes(data)
                self.assertEqual(sorted(path.name for path in folder.iterdir()), sorted([UNTOUCHED_FIXTURE.name, name]))
                runs[name] = self.run_verifiers(folder)

        self.assertEqual(sorted(control_runs), ["node", "python"])
        for verifier, run in control_runs.items():
            with self.subTest(verifier=verifier, folder="the untouched fixture alone"):
                self.assertEqual(run.returncode, 0, f"the control did not exit 0\n{report(run)}")
        for name, by_verifier in runs.items():
            self.assertEqual(sorted(by_verifier), ["node", "python"])
            for verifier, run in by_verifier.items():
                with self.subTest(verifier=verifier, damaged=name):
                    self.assertNotEqual(
                        run.returncode, 0, f"exit 0 over a folder with the damaged file {name}\n{report(run)}"
                    )
        self.assertEqual(UNTOUCHED_FIXTURE.read_bytes(), self.untouched, "the test changed a committed fixture")

    def damaged_copies(self, suffix: str, removed: tuple[str, ...]) -> dict[str, bytes]:
        """A copy of each source fixture without the members in `removed`, by the file name it carries."""
        copies: dict[str, bytes] = {}
        for name, fixture in self.sources.items():
            copy = {member: value for member, value in fixture.items() if member not in removed}
            self.assertLess(len(copy), len(fixture), f"{name} has none of {removed} to remove")
            self.assertEqual([member for member in removed if member in copy], [])
            # Nothing else is damaged: what is left is what the fixture has.
            self.assertEqual(copy, {member: fixture[member] for member in copy})
            copies[f"{Path(name).stem}.{suffix}.json"] = (json.dumps(copy, indent=2) + "\n").encode("utf-8")
        return copies

    def test_file_not_json(self) -> None:
        source = DAMAGED_FROM[0]
        whole = source.read_bytes()
        first_half = whole[: len(whole) // 2]
        self.assertTrue(is_json(whole), f"{source.name} is not JSON as committed")
        self.assertTrue(first_half, f"{source.name} is too short to halve")
        self.assertFalse(is_json(first_half), f"the first half of {source.name} is JSON")
        array = b"[]\n"
        self.assertEqual(json.loads(array), [])
        self.check_exit_nonzero(
            {
                f"{source.stem}.first-half.json": first_half,
                "json-array.json": array,
            }
        )

    def test_fixture_without_expected(self) -> None:
        self.check_exit_nonzero(self.damaged_copies("no-expected", removed=("expected",)))

    def test_fixture_without_token(self) -> None:
        self.check_exit_nonzero(self.damaged_copies("no-token", removed=("token", "tokenGeneral")))


if __name__ == "__main__":
    unittest.main()
