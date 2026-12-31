#!/usr/bin/env python3
"""Tests that both reference verifiers print their entries in the same order whatever the fixture files are named and in whatever order they were created.

README.md says the two verifiers print the same lines, and an implementer who
adds fixtures under their own names relies on that. The committed names are all
lower-case ASCII letters, digits and hyphens, so a difference in how Node and
Python list or sort the names of a folder would not show on fixtures/.
scripts/test_fixture_path_spellings.py varies how the folder's path is typed;
this file varies the names of the files inside the folder.

A few valid fixtures of different kinds (SOURCES) are copied under new names
into folders inside a temporary folder, and both verifiers are run from that
temporary folder with a folder's name as the one argument. Neither verifier
reads anything from a file's name: the kind printed in brackets is the file's
fixtureType member. The new names therefore do not keep the kind prefix, and
test_kind_in_brackets_is_read_from_the_file states that they need not.

An entry is what a verifier prints for one file: its PASS or FAIL word, the
file's name, the bracketed kind, its expected line and its observed line. The
folders, and what is checked for each:

  - mixed (MIXED_NAMES): upper and lower case, digits, hyphen, underscore, an
    extra dot and non-ASCII letters. The sequence of entries the Node verifier
    prints is the sequence the Python verifier prints, and both summary lines
    and exit codes agree.
  - above-ffff-low (ABOVE_FFFF_NAMES and LOW_NAMES): letters above U+FFFF
    beside letters below U+D800. The same holds.
  - above-ffff-high (ABOVE_FFFF_NAMES and HIGH_NAMES): letters above U+FFFF
    beside letters from U+E000 to U+FFFF. The two verifiers print the same
    entries, summary line and exit code, but not in the same order, so that
    one assertion is marked as an expected failure; its docstring holds the
    two orders. When the verifiers are made to agree, that test is reported as
    an unexpected success, which fails the run: remove the mark then.
  - created-forward and created-reverse: every name above, the files created
    in opposite orders. Each verifier prints the same sequence for both, so
    the order does not depend on the order in which a file system that lists
    by creation gives the names. On a file system that lists by name or by
    hash the two folders list alike, and the test holds as well.

No two names are the same once case and Unicode normal form are set aside, so
each is a file of its own on a file system that ignores either.

Only the temporary folder is written to; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_entry_order_by_file_name.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
VERIFIERS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
# One valid fixture of each token type; the names of a folder take them in turn.
SOURCES = (
    "ait-compact-valid.json",
    "bac-compact-valid.json",
    "cgt-general-valid.json",
    "da-compact-valid.json",
)

MIXED_NAMES = (
    # Upper and lower case: by code point Z comes before a, by alphabet after it.
    "Zeta.json",
    "alpha.json",
    "Beta-2.json",
    "beta_1.json",
    "A1.json",
    "aC3.json",
    # Digits: as text 10 comes before 9, as a number after it.
    "9.json",
    "10.json",
    "case-10.json",
    "case-9.json",
    # Hyphen, underscore, an extra dot and nothing, between the same letters.
    "a-b.json",
    "a_b.json",
    "a.b.json",
    "ab.json",
    "v1.2.json",
    "-lead.json",
    "_lead.json",
    # Non-ASCII letters: Latin with accents, Greek, Cyrillic and Han.
    "été.json",
    "Éclair.json",
    "straße.json",
    "Ωmega.json",
    "данные.json",
    "日本.json",
)
# Letters above U+FFFF, which UTF-16 writes as two code units from U+D800 to U+DFFF.
ABOVE_FFFF_NAMES = (
    "\U00010400-deseret.json",  # U+10400 DESERET CAPITAL LETTER LONG I
    "\U0001d400-bold.json",  # U+1D400 MATHEMATICAL BOLD CAPITAL A
)
# Letters below U+D800.
LOW_NAMES = (
    "Zulu.json",
    "alpha.json",
    "été.json",
    "日本.json",
)
# Letters from U+E000 to U+FFFF.
HIGH_NAMES = (
    "\ufb01-ligature.json",  # U+FB01 LATIN SMALL LIGATURE FI
    "\uff21-fullwidth.json",  # U+FF21 FULLWIDTH LATIN CAPITAL LETTER A
)

MIXED = "mixed"
ABOVE_FFFF_LOW = "above-ffff-low"
ABOVE_FFFF_HIGH = "above-ffff-high"
CREATED_FORWARD = "created-forward"
CREATED_REVERSE = "created-reverse"
EVERY_NAME = tuple(dict.fromkeys(MIXED_NAMES + ABOVE_FFFF_NAMES + LOW_NAMES + HIGH_NAMES))
# The names of each folder, in the order its files are created.
FOLDERS: dict[str, tuple[str, ...]] = {
    MIXED: MIXED_NAMES,
    ABOVE_FFFF_LOW: ABOVE_FFFF_NAMES + LOW_NAMES,
    ABOVE_FFFF_HIGH: ABOVE_FFFF_NAMES + HIGH_NAMES,
    CREATED_FORWARD: EVERY_NAME,
    CREATED_REVERSE: EVERY_NAME[::-1],
}
# The fixture each name is a copy of, the same in every folder that holds the name.
SOURCE_OF = {name: SOURCES[index % len(SOURCES)] for index, name in enumerate(EVERY_NAME)}

HEAD_RE = re.compile(r"^(PASS|FAIL)  (.+)  (\[.*\])$")
EXPECTED_PREFIX = "       expected: "
OBSERVED_PREFIX = "       observed: "


class Entry(NamedTuple):
    """What a verifier prints for one file, the folder prefix of its path set aside."""

    name: str
    word: str  # PASS or FAIL
    kind: str  # the bracketed fixture type after the path
    details: tuple[str, ...]  # the expected line and the observed line


def entries(stdout: str, folder: str) -> list[Entry]:
    """The entries of a verifier's output over one folder, in the order printed.

    A PASS or FAIL line that is not `word  folder/name  [kind]` is kept whole
    as the name, so that it is seen as an entry no file accounts for.
    """
    found: list[list[str]] = []
    open_entry = False
    for line in stdout.split("\n"):
        head = HEAD_RE.match(line)
        if head and head[2].startswith(f"{folder}/"):
            found.append([head[2][len(folder) + 1 :], head[1], head[3]])
            open_entry = True
        elif line.startswith(("PASS", "FAIL")):
            found.append([line, line[:4], ""])
            open_entry = True
        elif open_entry and line.startswith((EXPECTED_PREFIX, OBSERVED_PREFIX)):
            found[-1].append(line)
        else:
            open_entry = False
    return [Entry(parts[0], parts[1], parts[2], tuple(parts[3:])) for parts in found]


def folded(name: str) -> str:
    """A name with case and Unicode normal form set aside."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", name).casefold())


class EntryOrderByFileNameTest(unittest.TestCase):
    listed: dict[str, list[str]]
    codes: dict[tuple[str, str], int]
    stdout: dict[tuple[str, str], str]
    reports: dict[tuple[str, str], str]

    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="aap-entry-order-by-file-name-")
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cls.listed = {}
        for folder, names in FOLDERS.items():
            (root / folder).mkdir()
            for name in names:
                shutil.copyfile(FIXTURES / SOURCE_OF[name], root / folder / name)
            cls.listed[folder] = os.listdir(root / folder)

        cls.codes, cls.stdout, cls.reports = {}, {}, {}
        for folder in FOLDERS:
            for verifier, command in VERIFIERS.items():
                # Bytes, decoded here: text mode would turn a "\r\n" into "\n" and hide it.
                run = subprocess.run(
                    [*command, folder],
                    cwd=root,
                    # No bytecode, so that Python writes no __pycache__ in the repository.
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                    capture_output=True,
                    timeout=300,
                )
                key = verifier, folder
                cls.codes[key] = run.returncode
                cls.stdout[key] = run.stdout.decode("utf-8", "backslashreplace")
                stderr = run.stderr.decode("utf-8", "backslashreplace")
                cls.reports[key] = f"exit {run.returncode}\nstdout:\n{cls.stdout[key]}\nstderr:\n{stderr}"

    def entries(self, verifier: str, folder: str) -> list[Entry]:
        return entries(self.stdout[verifier, folder], folder)

    def names(self, verifier: str, folder: str) -> list[str]:
        return [entry.name for entry in self.entries(verifier, folder)]

    def summary_lines(self, verifier: str, folder: str) -> list[str]:
        return [line for line in self.stdout[verifier, folder].split("\n") if line.startswith("summary:")]

    def both_reports(self, folder: str) -> str:
        return f"node: {self.reports['node', folder]}\npython: {self.reports['python', folder]}"

    def check_same_summary_and_exit_code(self, folder: str) -> None:
        self.assertEqual(
            self.summary_lines("node", folder), self.summary_lines("python", folder), self.both_reports(folder)
        )
        self.assertEqual(self.codes["node", folder], self.codes["python", folder], self.both_reports(folder))

    def check_same_sequence(self, folder: str) -> None:
        # The names first, so that a difference in order reads as two lists of names.
        self.assertEqual(self.names("node", folder), self.names("python", folder))
        self.assertEqual(self.entries("node", folder), self.entries("python", folder))

    def test_every_name_is_a_file_of_its_own(self) -> None:
        for folder, names in FOLDERS.items():
            with self.subTest(folder=folder):
                self.assertEqual(len({folded(name) for name in names}), len(names))
                # The names as the file system gives them back, which is what a verifier reads.
                self.assertEqual(
                    sorted(unicodedata.normalize("NFC", name) for name in self.listed[folder]),
                    sorted(unicodedata.normalize("NFC", name) for name in names),
                )

    def test_names_mix_the_classes_they_are_named_for(self) -> None:
        stems = [name.removesuffix(".json") for name in MIXED_NAMES]
        for what, found in (
            ("upper case", any(c.isascii() and c.isupper() for stem in stems for c in stem)),
            ("lower case", any(c.isascii() and c.islower() for stem in stems for c in stem)),
            ("digit", any(c.isascii() and c.isdigit() for stem in stems for c in stem)),
            ("hyphen", any("-" in stem for stem in stems)),
            ("underscore", any("_" in stem for stem in stems)),
            ("extra dot", any("." in stem for stem in stems)),
            ("non-ASCII letter", any(not c.isascii() and c.isalpha() for stem in stems for c in stem)),
        ):
            with self.subTest(what=what):
                self.assertTrue(found)
        for names, low, high in (
            (MIXED_NAMES + LOW_NAMES, 0x0000, 0xD7FF),
            (HIGH_NAMES, 0xE000, 0xFFFF),
            (ABOVE_FFFF_NAMES, 0x10000, 0x10FFFF),
        ):
            for name in names:
                with self.subTest(name=name):
                    self.assertTrue(name.endswith(".json"))
                    self.assertTrue(all(low <= ord(c) <= high or c.isascii() for c in name))
                    self.assertTrue(any(low <= ord(c) <= high and c.isalpha() for c in name))

    def test_every_file_has_one_passing_entry(self) -> None:
        for folder, names in FOLDERS.items():
            total = len(names)
            for verifier in VERIFIERS:
                with self.subTest(folder=folder, verifier=verifier):
                    report = self.reports[verifier, folder]
                    self.assertEqual(self.codes[verifier, folder], 0, report)
                    self.assertEqual(
                        self.summary_lines(verifier, folder),
                        [f"summary: {total} pass, 0 fail ({total} fixtures)"],
                        report,
                    )
                    found = self.entries(verifier, folder)
                    self.assertEqual(sorted(entry.name for entry in found), sorted(self.listed[folder]), report)
                    for entry in found:
                        self.assertEqual(entry.word, "PASS", report)
                        self.assertEqual(len(entry.details), 2, report)

    def test_kind_in_brackets_is_read_from_the_file(self) -> None:
        """No name keeps its fixture's kind prefix, and each entry still shows that fixture's kind."""
        kind_of = {
            unicodedata.normalize("NFC", name): json.loads((FIXTURES / source).read_text(encoding="utf-8"))[
                "fixtureType"
            ]
            for name, source in SOURCE_OF.items()
        }
        self.assertEqual(sorted(set(kind_of.values())), ["ait", "bac", "cgt", "da"])
        for name, kind in kind_of.items():
            self.assertFalse(name.startswith(f"{kind}-"), name)
        for folder in FOLDERS:
            for verifier in VERIFIERS:
                with self.subTest(folder=folder, verifier=verifier):
                    for entry in self.entries(verifier, folder):
                        self.assertEqual(
                            entry.kind,
                            f"[{kind_of.get(unicodedata.normalize('NFC', entry.name))}]",
                            self.reports[verifier, folder],
                        )

    def test_same_sequence_for_mixed_names(self) -> None:
        self.check_same_sequence(MIXED)
        self.check_same_summary_and_exit_code(MIXED)

    def test_same_sequence_for_letters_above_ffff_beside_letters_below_d800(self) -> None:
        self.check_same_sequence(ABOVE_FFFF_LOW)
        self.check_same_summary_and_exit_code(ABOVE_FFFF_LOW)

    @unittest.expectedFailure
    def test_same_sequence_for_letters_above_ffff_beside_letters_from_e000_to_ffff(self) -> None:
        """Node sorts names by UTF-16 code unit, Python by code point.

        A letter above U+FFFF is two code units from U+D800 to U+DFFF, so Node
        puts it before a letter from U+E000 to U+FFFF and Python after it. The
        names, each written here with the code point of its first letter:

          node:   U+10400-deseret.json, U+1D400-bold.json, U+FB01-ligature.json, U+FF21-fullwidth.json
          python: U+FB01-ligature.json, U+FF21-fullwidth.json, U+10400-deseret.json, U+1D400-bold.json
        """
        self.check_same_sequence(ABOVE_FFFF_HIGH)

    def test_only_the_order_differs_for_letters_above_ffff_beside_letters_from_e000_to_ffff(self) -> None:
        """Holds whichever of the two orders the verifiers come to agree on."""
        self.assertEqual(
            sorted(self.entries("node", ABOVE_FFFF_HIGH)),
            sorted(self.entries("python", ABOVE_FFFF_HIGH)),
            self.both_reports(ABOVE_FFFF_HIGH),
        )
        self.check_same_summary_and_exit_code(ABOVE_FFFF_HIGH)

    def test_creation_order_does_not_change_the_sequence(self) -> None:
        self.assertEqual(FOLDERS[CREATED_REVERSE], FOLDERS[CREATED_FORWARD][::-1])
        for verifier in VERIFIERS:
            with self.subTest(verifier=verifier):
                report = (
                    f"{CREATED_FORWARD}: {self.reports[verifier, CREATED_FORWARD]}\n"
                    f"{CREATED_REVERSE}: {self.reports[verifier, CREATED_REVERSE]}"
                )
                self.assertEqual(self.names(verifier, CREATED_FORWARD), self.names(verifier, CREATED_REVERSE))
                self.assertEqual(
                    self.entries(verifier, CREATED_FORWARD), self.entries(verifier, CREATED_REVERSE), report
                )
                self.assertEqual(
                    self.summary_lines(verifier, CREATED_FORWARD),
                    self.summary_lines(verifier, CREATED_REVERSE),
                    report,
                )
                self.assertEqual(self.codes[verifier, CREATED_FORWARD], self.codes[verifier, CREATED_REVERSE], report)


if __name__ == "__main__":
    unittest.main()
