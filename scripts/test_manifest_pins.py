#!/usr/bin/env python3
"""Tests that MANIFEST.sha256 matches the committed bytes it pins.

Each manifest line is a lowercase SHA-256 digest, two spaces and a path from
the repository root. Every listed path must exist with the digest its line
records, every *.json file under fixtures/ must be listed, and no path may be
listed twice. The manifest also lists files outside fixtures/ (the test keys
and two vendored schemas); their digests are held the same way.

Usage:
    python3 scripts/test_manifest_pins.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import hashlib
import re
import unittest
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST = REPO_ROOT / "MANIFEST.sha256"
FIXTURES = REPO_ROOT / "fixtures"
ENTRY_RE = re.compile(r"([0-9a-f]{64})  (\S.*)")


def manifest_entries() -> list[tuple[str, str]]:
    """The (digest, path) pair of every manifest line, in file order."""
    entries = []
    for number, line in enumerate(MANIFEST.read_text(encoding="utf-8").splitlines(), 1):
        match = ENTRY_RE.fullmatch(line)
        if match is None:
            raise AssertionError(f"MANIFEST.sha256 line {number} is not '<sha256>  <path>': {line!r}")
        entries.append((match[1], match[2]))
    return entries


class ManifestPinsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.entries = manifest_entries()

    def test_every_listed_path_has_the_listed_digest(self) -> None:
        self.assertTrue(self.entries, "MANIFEST.sha256 lists no path")
        for digest, name in self.entries:
            with self.subTest(path=name):
                path = REPO_ROOT / name
                self.assertTrue(path.is_file(), f"{name} is listed in MANIFEST.sha256 but is not a file")
                self.assertEqual(
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                    digest,
                    f"{name} does not have the SHA-256 MANIFEST.sha256 lists",
                )

    def test_every_fixture_is_listed(self) -> None:
        fixtures = {path.relative_to(REPO_ROOT).as_posix() for path in FIXTURES.rglob("*.json")}
        self.assertTrue(fixtures, "fixtures/ holds no *.json file")
        unlisted = sorted(fixtures - {name for _, name in self.entries})
        self.assertEqual(unlisted, [], f"not listed in MANIFEST.sha256: {', '.join(unlisted)}")

    def test_no_path_is_listed_twice(self) -> None:
        counts = Counter(name for _, name in self.entries)
        repeated = sorted(name for name, count in counts.items() if count > 1)
        self.assertEqual(repeated, [], f"listed more than once in MANIFEST.sha256: {', '.join(repeated)}")


if __name__ == "__main__":
    unittest.main()
