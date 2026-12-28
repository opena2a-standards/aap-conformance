#!/usr/bin/env python3
"""Tests that scripts/generate-fixtures.mjs reproduces every committed fixture.

The generator is run with `--out` naming a temporary folder, so nothing in the
repository is written. The files it writes must have the same names as the files
in fixtures/, and each must be byte-identical to the committed one. A hand edit
of a fixture, a fixture the generator does not write, and a generator change
whose output was not committed all fail here.

scripts/test_manifest_pins.py holds MANIFEST.sha256 to the fixture bytes; this
module holds the fixture bytes to the generator.

The tests need node on PATH and the Node dependency installed (`npm install`).
They fail, rather than skip, without them.

Usage:
    python3 scripts/test_generator_reproduces_fixtures.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
GENERATOR = REPO_ROOT / "scripts" / "generate-fixtures.mjs"


def folder_bytes(folder: Path) -> dict[str, bytes]:
    """The bytes of every file under `folder`, by path relative to it."""
    return {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


def differences(committed: dict[str, bytes], generated: dict[str, bytes]) -> list[str]:
    """One line for each file that is on one side only or whose bytes differ."""
    lines = []
    for name in sorted(committed.keys() | generated.keys()):
        if name not in generated:
            lines.append(f"{name}: committed, but the generator does not write it")
        elif name not in committed:
            lines.append(f"{name}: written by the generator, but not committed")
        elif committed[name] != generated[name]:
            lines.append(f"{name}: the committed bytes are not the ones the generator writes")
    return lines


class GeneratorReproducesFixturesTest(unittest.TestCase):
    def test_generator_writes_the_committed_fixtures(self) -> None:
        committed = folder_bytes(FIXTURES)
        self.assertTrue(committed, "fixtures/ holds no file")
        with tempfile.TemporaryDirectory() as out:
            run = subprocess.run(
                ["node", str(GENERATOR), "--out", out], cwd=out, capture_output=True, timeout=300
            )
            self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", "replace")[-2000:])
            generated = folder_bytes(Path(out) / "fixtures")
        found = differences(committed, generated)
        self.assertEqual(found, [], "fixtures/ is not what the generator writes:\n" + "\n".join(found))


class DifferencesTest(unittest.TestCase):
    def test_same_files_have_no_difference(self) -> None:
        self.assertEqual(differences({"a.json": b"{}\n"}, {"a.json": b"{}\n"}), [])

    def test_changed_missing_and_extra_files_are_each_reported(self) -> None:
        found = differences(
            {"changed.json": b"{}\n", "hand-written.json": b"{}\n"},
            {"changed.json": b"{}", "uncommitted.json": b"{}\n"},
        )
        self.assertEqual(
            found,
            [
                "changed.json: the committed bytes are not the ones the generator writes",
                "hand-written.json: committed, but the generator does not write it",
                "uncommitted.json: written by the generator, but not committed",
            ],
        )


if __name__ == "__main__":
    unittest.main()
