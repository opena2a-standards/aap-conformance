#!/usr/bin/env python3
"""Tests that package.json's engines.node starts at the Node.js the README names.

The README's "Run it" part says which Node.js the suite is verified on, as
"Node.js <major>" (test_readme_versions.py keeps that sentence in step with
CI). npm reads `engines.node` of package.json and warns at install time when
the running Node.js is outside it, so the range must start at the lowest major
the README names: a lower start promises a Node.js nobody verified, a higher
one warns a person off a Node.js the README says is fine. package-lock.json
repeats the engines value in its root entry (`packages[""].engines`), as npm
writes it, and `npm ci` reads the lock, so the two must say the same.

The README is read the way test_readme_versions.py reads it, with that file's
own pattern. The tests read files only: they need neither node nor npm.

Usage:
    python3 scripts/test_package_engines.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_readme_versions as readme_versions  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
README = REPO_ROOT / "README.md"
PACKAGE = REPO_ROOT / "package.json"
LOCK = REPO_ROOT / "package-lock.json"
ANY = (0, 0, 0)  # the lower bound of a range that sets none
OPERATOR_SPACE = re.compile(r"(>=|<=|>|<|=|\^|~>?)\s+")
HYPHEN = re.compile(r"^(\S+)\s+-\s+\S+$")
# One comparator: an operator (or none) and a version of one to three parts,
# any of which may be a wildcard. A pre-release or build tag does not match.
COMPARATOR = re.compile(r"^(>=|<=|>|<|=|\^|~>?|)v?([0-9]+|[xX*])(?:\.([0-9]+|[xX*]))?(?:\.([0-9]+|[xX*]))?$")


def comparator_lower_bound(token: str) -> tuple[int, int, int]:
    """The lowest release version the comparator `token` admits."""
    match = COMPARATOR.match(token)
    if not match:
        raise ValueError(f"cannot read the comparator {token!r}")
    operator = match.group(1)
    parts: list[int] = []
    for part in match.group(2, 3, 4):
        if part is None or part in "xX*":
            break
        parts.append(int(part))
    if operator in {"<", "<="} or not parts:
        return ANY
    if operator == ">":
        # ">21" starts at 22.0.0, ">21.5" at 21.6.0, ">21.5.3" at 21.5.4.
        parts[-1] += 1
    major, minor, patch = (parts + [0, 0])[:3]
    return (major, minor, patch)


def lower_bound(node_range: str) -> tuple[int, int, int]:
    """The lowest release version the npm range `node_range` admits.

    A range is alternatives joined by `||`; each is comparators that must all
    hold, so its start is the highest of theirs, and the range starts at the
    lowest alternative. `(0, 0, 0)` says the range sets no lower bound.
    """
    bounds = []
    for alternative in node_range.split("||"):
        alternative = OPERATOR_SPACE.sub(r"\1", alternative.strip())
        hyphen = HYPHEN.match(alternative)
        tokens = [hyphen.group(1)] if hyphen else alternative.split()
        bounds.append(max([comparator_lower_bound(token) for token in tokens], default=ANY))
    return min(bounds)


def lowest_readme_node(readme: str) -> int | None:
    """The lowest "Node.js <major>" the README text names, or None."""
    named = [int(version) for version in readme_versions.README_NODE.findall(readme)]
    return min(named) if named else None


class LowerBoundTest(unittest.TestCase):
    """The reader of the range, on the forms npm accepts."""

    def test_at_least_forms(self) -> None:
        for node_range in (">=22", ">= 22", ">=22.0.0", ">=v22.x", ">=22 <25", "<25 >=22"):
            with self.subTest(node_range=node_range):
                self.assertEqual(lower_bound(node_range), (22, 0, 0))

    def test_other_forms_that_start_at_a_version(self) -> None:
        cases = {
            "22": (22, 0, 0),
            "22.x": (22, 0, 0),
            "^22.11.0": (22, 11, 0),
            "~22.4": (22, 4, 0),
            "=22.1.2": (22, 1, 2),
            "22 - 24": (22, 0, 0),
            ">21": (22, 0, 0),
            ">21.5": (21, 6, 0),
            ">21.5.3": (21, 5, 4),
            ">=20 >=22": (22, 0, 0),
        }
        for node_range, expected in cases.items():
            with self.subTest(node_range=node_range):
                self.assertEqual(lower_bound(node_range), expected)

    def test_alternatives_start_at_the_lowest(self) -> None:
        self.assertEqual(lower_bound("^24 || ^22.11.0"), (22, 11, 0))
        self.assertEqual(lower_bound(">=22 || 20"), (20, 0, 0))

    def test_a_range_with_no_lower_bound(self) -> None:
        for node_range in ("*", "", "x", "<25", "<=24.1", ">=22 || *"):
            with self.subTest(node_range=node_range):
                self.assertEqual(lower_bound(node_range), ANY)

    def test_an_unreadable_range_is_an_error(self) -> None:
        for node_range in ("lts", ">=22.0.0-rc.1", "latest || 22", ">=", "22.1.2.3"):
            with self.subTest(node_range=node_range):
                with self.assertRaises(ValueError):
                    lower_bound(node_range)


class LowestReadmeNodeTest(unittest.TestCase):
    def test_the_lowest_of_the_versions_named(self) -> None:
        self.assertEqual(lowest_readme_node("verified on Node.js 24 and Node.js 22, not Node.js 100"), 22)

    def test_a_text_that_names_none(self) -> None:
        self.assertIsNone(lowest_readme_node("Two verifiers (Node and Python), run with node 22."))


class PackageEnginesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.package = json.loads(PACKAGE.read_text(encoding="utf-8"))
        self.lock = json.loads(LOCK.read_text(encoding="utf-8"))
        self.readme_node = lowest_readme_node(README.read_text(encoding="utf-8"))

    def engines_node(self) -> str:
        engines = self.package.get("engines")
        self.assertIsInstance(engines, dict, "package.json has no engines object")
        node_range = engines.get("node")
        self.assertIsInstance(node_range, str, "package.json engines has no node range")
        self.assertTrue(node_range.strip(), "package.json engines.node is empty")
        return node_range

    def test_package_declares_engines_node(self) -> None:
        self.engines_node()

    def test_engines_node_starts_at_the_lowest_node_the_readme_names(self) -> None:
        self.assertIsNotNone(self.readme_node, 'README.md names no "Node.js <major>" version')
        node_range = self.engines_node()
        self.assertEqual(
            lower_bound(node_range),
            (self.readme_node, 0, 0),
            f'package.json engines.node is "{node_range}", but the lowest Node.js README.md '
            f'names is {self.readme_node}: write it as ">={self.readme_node}"',
        )

    def test_lock_root_entry_carries_the_same_engines(self) -> None:
        root = self.lock.get("packages", {}).get("")
        self.assertIsInstance(root, dict, 'package-lock.json has no root entry (packages[""])')
        self.assertEqual(
            root.get("engines"),
            self.package.get("engines"),
            'package-lock.json packages[""].engines differs from package.json engines: '
            "run `npm install --package-lock-only`",
        )


if __name__ == "__main__":
    unittest.main()
