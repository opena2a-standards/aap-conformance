#!/usr/bin/env python3
"""Tests that every line of verifiers/python/requirements.txt states a lowest version.

The README has a reader run `pip install -r verifiers/python/requirements.txt`
and then the Python verifier. When a line carries no lower bound, pip leaves an
older copy that the reader's environment already holds in place ("Requirement
already satisfied"), and the verifier can then fail on the fixtures for a reason
the reader cannot see. These tests hold the file to three rules:

- it holds at least one requirement line once blank lines and comments are left
  out;
- every requirement line carries a version specifier that sets a lower bound:
  `>=`, `==` or `~=`, followed by a version. `>`, `<`, `<=`, `!=` and `===` set
  none, and neither does a comparison in an environment marker
  (`; python_version >= '3.9'`) or text in a comment;
- the version of that package installed for the interpreter that runs the test
  is not lower than the bound, so the bound is one the repository's own checks
  are known to pass with.

Versions are compared by their numeric release parts (`42.0.0`, with an epoch
`1!` in front of it where there is one), a missing part counting as zero: `1.4`
and `1.4.0` are the same. What follows the release (`rc1`, `.post1`, `.*`,
`+local`) is not compared. Where a line states several lower bounds, the highest
is the one that holds.

That the file names only index packages the verifier imports, and all of them,
is the subject of test_python_requirements_file.py and
test_python_requirements_cover_imports.py.

They need the Python verifier's dependencies (verifiers/python/requirements.txt)
installed for the interpreter that runs them. They use the standard library
only, do not run pip, use no network and write nothing.

Usage:
    python3 scripts/test_python_requirements_lower_bounds.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import re
import unittest
from importlib.metadata import PackageNotFoundError, version as installed_version
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS = REPO_ROOT / "verifiers" / "python" / "requirements.txt"

COMMENT = re.compile(r"(^|\s+)#.*$")
# A distribution's name and its optional extras, at the start of a line.
NAME = re.compile(
    r"(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*"
)
# One clause of a version specifier. `===` stands before `==`, so that it is not
# read as `==` with a version that starts with `=`.
CLAUSE = re.compile(r"(?P<operator>===|~=|==|!=|<=|>=|<|>)\s*(?P<version>\S+)")
LOWER_BOUND_OPERATORS = ("==", ">=", "~=")
# The start of a version: an optional `v`, an optional epoch and the release.
RELEASE = re.compile(r"[vV]?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)")

Release = tuple[int, tuple[int, ...]]


def requirement_lines(text: str) -> list[tuple[int, str]]:
    """Each line of `text` that is neither blank nor a comment, with its number.

    A line that ends in a backslash is joined with the next one, and a comment
    is cut where it starts, as pip does both.
    """
    lines = []
    joined = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not joined:
            start = number
        if raw.endswith("\\"):
            joined += raw[:-1]
            continue
        line = COMMENT.sub("", joined + raw).strip()
        joined = ""
        if line:
            lines.append((start, line))
    line = COMMENT.sub("", joined).strip()
    if line:
        lines.append((start, line))
    return lines


def release_of(version: str) -> Release | None:
    """The epoch and the numeric release parts `version` starts with, or None.

    Zeros at the end of the release are dropped, so that `1.4` and `1.4.0`
    compare as equal.
    """
    match = RELEASE.match(version.strip())
    if not match:
        return None
    parts = [int(part) for part in match.group("release").split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return int(match.group("epoch") or 0), tuple(parts)


def shown(release: Release) -> str:
    """`release` as a version is written."""
    epoch, parts = release
    return (f"{epoch}!" if epoch else "") + ".".join(str(part) for part in parts)


def lower_bound(line: str) -> tuple[str, Release] | None:
    """The name `line` requires and the lowest version it allows, or None.

    None says that the line states no lower bound: it has no version specifier,
    none of its clauses is `>=`, `==` or `~=` followed by a version, or it is
    not a requirement this reading understands (an option, an address, a direct
    reference). An environment marker, after `;`, is not part of the specifier.
    """
    match = NAME.match(line)
    if not match:
        return None
    # What follows the name up to the marker, without pip's ` --hash=...`.
    specifier = re.split(r"\s--", line[match.end():].split(";", 1)[0], maxsplit=1)[0].strip()
    if specifier.startswith("(") and specifier.endswith(")"):
        specifier = specifier[1:-1].strip()
    if not specifier:
        return None
    bounds = []
    for clause in specifier.split(","):
        found = CLAUSE.fullmatch(clause.strip())
        if not found:
            return None
        if found.group("operator") in LOWER_BOUND_OPERATORS:
            release = release_of(found.group("version"))
            if release is None:
                return None
            bounds.append(release)
    if not bounds:
        return None
    return match.group("name"), max(bounds)


class ReleaseTest(unittest.TestCase):
    """The reading and the order of versions, on versions made here."""

    def test_the_numeric_release_parts_are_read(self) -> None:
        cases = {
            "1.2": (0, (1, 2)),
            "42.0.0": (0, (42,)),
            "1.4.0": (0, (1, 4)),
            "0.0": (0, (0,)),
            "1.5.1": (0, (1, 5, 1)),
            "3.0.0rc1": (0, (3,)),
            "2.1.post3": (0, (2, 1)),
            "1.*": (0, (1,)),
            "1.2+local.7": (0, (1, 2)),
            "v1.2": (0, (1, 2)),
            "2!1.0": (2, (1,)),
            " 1.2 ": (0, (1, 2)),
        }
        for version, expected in cases.items():
            with self.subTest(version=version):
                self.assertEqual(release_of(version), expected)

    def test_text_that_starts_with_no_number_is_no_version(self) -> None:
        for version in ("", "latest", ".5", "*", "rc1"):
            with self.subTest(version=version):
                self.assertIsNone(release_of(version))

    def test_versions_are_ordered_by_number_not_by_text(self) -> None:
        ordered = ["0.9", "1", "1.0.1", "1.2", "1.10", "2.0", "10.0", "1!0.1"]
        releases = [release_of(version) for version in ordered]
        self.assertEqual(sorted(releases), releases)
        self.assertEqual(len(set(releases)), len(releases))

    def test_a_missing_part_counts_as_zero(self) -> None:
        self.assertEqual(release_of("1.4"), release_of("1.4.0"))
        self.assertLess(release_of("1.4"), release_of("1.4.1"))
        self.assertLess(release_of("1"), release_of("1.0.1"))


class LowerBoundTest(unittest.TestCase):
    """The reading of one requirement line, on lines made here."""

    def test_a_bare_name_has_no_bound(self) -> None:
        self.assertIsNone(lower_bound("somepackage"))

    def test_a_lower_bound_is_accepted(self) -> None:
        self.assertEqual(lower_bound("somepackage>=1.2"), ("somepackage", (0, (1, 2))))

    def test_each_operator_that_sets_a_lower_bound(self) -> None:
        cases = {
            "somepackage>=1.2": (0, (1, 2)),
            "somepackage==1.2.3": (0, (1, 2, 3)),
            "somepackage~=1.4.2": (0, (1, 4, 2)),
            "somepackage==1.*": (0, (1,)),
            "somepackage >= 1.2": (0, (1, 2)),
            "somepackage (>=1.2)": (0, (1, 2)),
            "somepackage[extra,other]>=1.2": (0, (1, 2)),
            "somepackage>=1.2,<2": (0, (1, 2)),
            "somepackage<2,>=1.2": (0, (1, 2)),
            "somepackage!=1.3,>=1.2": (0, (1, 2)),
            "somepackage>=1.2,>=1.10": (0, (1, 10)),
            "somepackage>=1.2; python_version < '3.11'": (0, (1, 2)),
            "somepackage>=1.2 --hash=sha256:00ff": (0, (1, 2)),
            "somepackage>=1.2rc1": (0, (1, 2)),
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(lower_bound(line), ("somepackage", expected))

    def test_the_name_is_reported_as_written(self) -> None:
        self.assertEqual(lower_bound("Some_Package.x>=1.0")[0], "Some_Package.x")

    def test_lines_that_set_no_lower_bound(self) -> None:
        lines = [
            "somepackage",
            "somepackage[extra]",
            "somepackage<2",
            "somepackage<=2",
            "somepackage>1.2",
            "somepackage!=1.2",
            "somepackage===1.2",
            "somepackage<2,!=1.5",
            "somepackage>=",
            "somepackage==",
            "somepackage>=latest",
            "somepackage>=1.2,",
            "somepackage; python_version >= '3.9'",
            "somepackage<2; python_version >= '3.9'",
            "somepackage --hash=sha256:00ff",
            "somepackage @ https://example.invalid/somepackage>=1.2.zip",
            "-r other>=1.2.txt",
            "--index-url=https://example.invalid/simple",
            "",
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertIsNone(lower_bound(line))


class RequirementLinesTest(unittest.TestCase):
    """The reading of a requirements file, on text made here."""

    def test_blank_lines_and_comments_are_left_out(self) -> None:
        text = (
            "# somepackage>=1.2\n"
            "\n"
            "   \n"
            "one>=1.0\n"
            "two  # >=2.0\n"
            "  three==3.0  \n"
        )
        self.assertEqual(requirement_lines(text), [(4, "one>=1.0"), (5, "two"), (6, "three==3.0")])

    def test_a_bound_in_a_comment_is_no_bound(self) -> None:
        (_, line), = requirement_lines("somepackage  # >=1.2\n")
        self.assertIsNone(lower_bound(line))

    def test_a_file_of_comments_holds_no_requirement(self) -> None:
        self.assertEqual(requirement_lines("# nothing\n\n  # still nothing\n"), [])
        self.assertEqual(requirement_lines(""), [])

    def test_a_line_continued_with_a_backslash_is_one_line(self) -> None:
        self.assertEqual(
            requirement_lines("one\\\n>=1.0\ntwo>=2.0\nthree \\"),
            [(1, "one>=1.0"), (3, "two>=2.0"), (4, "three")],
        )

    def test_a_last_line_without_a_newline_is_read(self) -> None:
        self.assertEqual(requirement_lines("one>=1.0\ntwo>=2.0"), [(1, "one>=1.0"), (2, "two>=2.0")])


class RequirementsFileTest(unittest.TestCase):
    """verifiers/python/requirements.txt itself."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.lines = requirement_lines(REQUIREMENTS.read_text(encoding="utf-8"))

    def test_the_path_does_not_depend_on_the_working_directory(self) -> None:
        self.assertTrue(REQUIREMENTS.is_absolute())
        self.assertEqual(REQUIREMENTS.relative_to(REPO_ROOT).as_posix(), "verifiers/python/requirements.txt")
        self.assertTrue((REPO_ROOT / "scripts" / Path(__file__).name).is_file())

    def test_the_file_holds_a_requirement(self) -> None:
        self.assertTrue(self.lines, f"{REQUIREMENTS} holds no requirement line")

    def test_every_line_states_a_lower_bound(self) -> None:
        self.assertTrue(self.lines, f"{REQUIREMENTS} holds no requirement line")
        without = [
            f"line {number}: {line!r} has no `>=`, `==` or `~=` followed by a version"
            for number, line in self.lines
            if lower_bound(line) is None
        ]
        self.assertEqual(without, [], "\n".join(without))

    def test_the_installed_version_is_not_below_the_bound(self) -> None:
        compared = 0
        found = []
        for number, line in self.lines:
            bound = lower_bound(line)
            if bound is None:
                continue  # Reported by test_every_line_states_a_lower_bound.
            name, lowest = bound
            try:
                installed = installed_version(name)
            except PackageNotFoundError:
                found.append(f"line {number}: {name} is not installed for this interpreter")
                continue
            release = release_of(installed)
            if release is None:
                found.append(f"line {number}: {name}'s installed version {installed!r} is not read")
                continue
            compared += 1
            if release < lowest:
                found.append(
                    f"line {number}: {name} {installed} is installed, lower than the bound {shown(lowest)}"
                )
        self.assertEqual(found, [], "\n".join(found))
        self.assertGreater(compared, 0, "no line's bound was compared with an installed version")


if __name__ == "__main__":
    unittest.main()
