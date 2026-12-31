#!/usr/bin/env python3
"""Tests that both reference verifiers give every fixture the same entry when the folder's path has a space, non-ASCII letters, a symbolic link or a trailing slash.

README.md and docs/using-the-fixtures.md invite a user to copy the fixture set
into their own tree and run the reference verifiers over the copy. The folder
the copy lands in is named by the user's machine, not by this repository, and
the path a user types may end in a slash or pass through a symbolic link. None
of that may change a verdict. scripts/test_verifier_environment.py shows that a
fixture's entry does not depend on the working directory, time zone and locale
of the run; this file shows that it does not depend on the path of the folder.

fixtures/ is copied into a temporary folder under each of these shapes (SHAPES):

  - a folder whose name holds a space;
  - a folder whose name holds non-ASCII letters;
  - a symbolic link that points at a plain copy of the folder;
  - a plain copy, given with a trailing slash.

The Node verifier (verifiers/node/verify.mjs) and the Python verifier
(verifiers/python/verify.py) are run over each path as the repository's check
runs them: from the verifier's own folder, with the path as the one argument.
The baseline is the same run over the committed fixtures/.

An entry is what a verifier prints for one file: its PASS or FAIL word, the
bracketed fixture type after the path, its expected line and its observed line.
The folder prefix of the printed path is set aside, so an entry is held under
the file's name. The tests check that:

  - test_baseline: over fixtures/ each verifier exits 0, its summary line
    reports 0 fail, and it prints one whole entry for every file of fixtures/;
  - one test for each shape: both verifiers exit 0; the two print the same
    entries, paths included, in the same order, and the same summary line; each
    prints as many entries as fixtures/ has files; and every fixture's entry
    and the summary line are what the same verifier prints in the baseline;
  - test_shapes_are_what_they_say: each path does have the shape it is named
    for, and the folder it leads to holds the files of fixtures/, byte for byte.

The symbolic-link test is skipped only where the operating system refuses to
create a symbolic link. A verifier that fails or differs on a shape is a fault
in that verifier: these tests are not to be loosened to fit it.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_fixture_folder_path_names.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
# Each verifier's folder and the command run in it, without the path argument.
# The check runs `(cd verifiers/node && node verify.mjs ../../fixtures)` and
# `(cd verifiers/python && python3 verify.py ../../fixtures)`.
VERIFIERS: dict[str, tuple[Path, list[str]]] = {
    "node": (REPO_ROOT / "verifiers" / "node", ["node", "verify.mjs"]),
    "python": (REPO_ROOT / "verifiers" / "python", [sys.executable, "verify.py"]),
}
BASELINE = "committed fixtures/"
BASELINE_ARGUMENT = os.path.join("..", "..", "fixtures")

SPACE = "folder name with a space"
NON_ASCII = "folder name with non-ASCII letters"
SYMLINK = "symbolic link to a plain copy"
TRAILING_SLASH = "plain copy given with a trailing slash"
SHAPES = (SPACE, NON_ASCII, SYMLINK, TRAILING_SLASH)
# The name each shape's folder has in the temporary folder.
SPACE_NAME = "my fixtures"
NON_ASCII_NAME = "fixtures-café-Größe-данные-夹具"  # Latin with accents, Cyrillic and Han
SYMLINK_TARGET_NAME = "linked-to"
SYMLINK_NAME = "link"
TRAILING_SLASH_NAME = "plain"

HEAD_RE = re.compile(r"^(PASS|FAIL)  (.+\.json)  (.*)$")
EXPECTED_PREFIX = "       expected: "
OBSERVED_PREFIX = "       observed: "


class Entry(NamedTuple):
    """What a verifier prints for one file, without the file's path."""

    word: str  # PASS or FAIL
    kind: str  # what follows the path on the first line: the bracketed fixture type
    details: tuple[str, ...]  # the expected line and the observed line


def entries(stdout: str) -> list[tuple[str, Entry]]:
    """The (printed path, entry) of each entry in a verifier's output, in the order printed.

    A PASS or FAIL line that names no .json file is kept under the whole line,
    so that it is seen as an entry no fixture accounts for.
    """
    found: list[tuple[str, list[str]]] = []
    open_entry = False
    for line in stdout.splitlines():
        head = HEAD_RE.match(line)
        if head:
            found.append((head[2], [head[1], head[3]]))
            open_entry = True
        elif line.startswith(("PASS", "FAIL")):
            found.append((line, [line[:4], ""]))
            open_entry = True
        elif open_entry and line.startswith((EXPECTED_PREFIX, OBSERVED_PREFIX)):
            found[-1][1].append(line)
        else:
            open_entry = False
    return [(path, Entry(parts[0], parts[1], tuple(parts[2:]))) for path, parts in found]


def file_name(printed_path: str) -> str:
    """A printed path with its folder prefix set aside."""
    return re.split(r"[\\/]", printed_path)[-1]


def by_file_name(printed: list[tuple[str, Entry]]) -> list[tuple[str, Entry]]:
    return [(file_name(path), entry) for path, entry in printed]


def summary_lines(run: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in run.stdout.splitlines() if line.startswith("summary:")]


def report(run: subprocess.CompletedProcess[str]) -> str:
    return f"exit {run.returncode}\nstdout:\n{run.stdout[-3000:]}\nstderr:\n{run.stderr[-2000:]}"


def run_verifier(verifier: str, argument: str) -> subprocess.CompletedProcess[str]:
    folder, command = VERIFIERS[verifier]
    return subprocess.run(
        [*command, argument],
        cwd=folder,
        # No bytecode, so that Python writes no __pycache__ in the repository.
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        encoding="utf-8",
        # Output in another encoding is then a difference in an entry, not an
        # error that names no fixture.
        errors="backslashreplace",
        timeout=300,
    )


class FixtureFolderPathNamesTest(unittest.TestCase):
    names: list[str]
    # The path given to the verifiers for each shape. SYMLINK is absent where
    # the operating system refused to create the link.
    arguments: dict[str, str]
    symlink_refused: str | None
    runs: dict[tuple[str, str], subprocess.CompletedProcess[str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.names = sorted(path.name for path in FIXTURES.iterdir() if path.is_file())
        tmp = tempfile.TemporaryDirectory(prefix="aap-fixture-folder-path-names-")
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)

        cls.arguments = {}
        for shape, name in (
            (SPACE, SPACE_NAME),
            (NON_ASCII, NON_ASCII_NAME),
            (TRAILING_SLASH, TRAILING_SLASH_NAME),
            (SYMLINK, SYMLINK_TARGET_NAME),
        ):
            shutil.copytree(FIXTURES, root / name)
            cls.arguments[shape] = str(root / name)
        cls.arguments[TRAILING_SLASH] += os.sep
        cls.symlink_refused = None
        try:
            os.symlink(root / SYMLINK_TARGET_NAME, root / SYMLINK_NAME, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            cls.symlink_refused = f"{type(exc).__name__}: {exc}"
            del cls.arguments[SYMLINK]
        else:
            cls.arguments[SYMLINK] = str(root / SYMLINK_NAME)

        cls.runs = {
            (verifier, shape): run_verifier(verifier, argument)
            for verifier in VERIFIERS
            for shape, argument in ((BASELINE, BASELINE_ARGUMENT), *cls.arguments.items())
        }

    def setUp(self) -> None:
        self.assertNotEqual(self.names, [], f"{FIXTURES} holds no file, so nothing would be verified")

    def skip_unless_made(self, shape: str) -> None:
        if shape == SYMLINK and self.symlink_refused is not None:
            self.skipTest(f"the operating system refused to create a symbolic link ({self.symlink_refused})")
        self.assertIn(shape, self.arguments)

    def test_baseline(self) -> None:
        total = len(self.names)
        for verifier in VERIFIERS:
            run = self.runs[verifier, BASELINE]
            printed = by_file_name(entries(run.stdout))
            with self.subTest(verifier=verifier, check="exit code"):
                self.assertEqual(run.returncode, 0, report(run))
            with self.subTest(verifier=verifier, check="summary line"):
                self.assertEqual(summary_lines(run), [f"summary: {total} pass, 0 fail ({total} fixtures)"], report(run))
            with self.subTest(verifier=verifier, check="files with an entry"):
                self.assertEqual(sorted(name for name, _ in printed), self.names, report(run))
            for name, entry in printed:
                with self.subTest(verifier=verifier, fixture=name):
                    self.assertEqual(entry.word, "PASS", entry)
                    self.assertRegex(entry.kind, r"^\[[^\[\]]+\]$")
                    self.assertEqual(len(entry.details), 2, entry)
                    self.assertTrue(entry.details[0].startswith(EXPECTED_PREFIX), entry)
                    self.assertTrue(entry.details[1].startswith(OBSERVED_PREFIX), entry)

    def check_shape(self, shape: str) -> None:
        self.skip_unless_made(shape)
        total = len(self.names)
        node, python = self.runs["node", shape], self.runs["python", shape]

        for verifier in VERIFIERS:
            run = self.runs[verifier, shape]
            with self.subTest(shape=shape, verifier=verifier, check="exit code"):
                self.assertEqual(run.returncode, 0, report(run))

        with self.subTest(shape=shape, check="the two verifiers print the same entries"):
            node_entries, python_entries = entries(node.stdout), entries(python.stdout)
            self.assertEqual(len(node_entries), total, report(node))
            self.assertEqual(len(python_entries), total, report(python))
            for position, (from_node, from_python) in enumerate(zip(node_entries, python_entries), 1):
                self.assertEqual(from_node, from_python, f"entry {position} differs between node and python")
        with self.subTest(shape=shape, check="the two verifiers print the same summary line"):
            self.assertEqual(len(summary_lines(node)), 1, report(node))
            self.assertEqual(summary_lines(node), summary_lines(python))

        for verifier in VERIFIERS:
            run, baseline = self.runs[verifier, shape], self.runs[verifier, BASELINE]
            printed = by_file_name(entries(run.stdout))
            baseline_entries = dict(by_file_name(entries(baseline.stdout)))
            with self.subTest(shape=shape, verifier=verifier, check="summary line"):
                self.assertEqual(summary_lines(run), summary_lines(baseline), report(run))
            with self.subTest(shape=shape, verifier=verifier, check="number of entries"):
                self.assertEqual(len(printed), total, report(run))
            with self.subTest(shape=shape, verifier=verifier, check="files with an entry"):
                self.assertEqual(sorted(name for name, _ in printed), self.names, report(run))
            compared = 0
            shaped = dict(printed)
            for name in self.names:
                with self.subTest(shape=shape, verifier=verifier, fixture=name):
                    self.assertIn(name, baseline_entries, "the baseline run printed no entry for this fixture")
                    self.assertIn(name, shaped, "this run printed no entry for this fixture")
                    self.assertEqual(shaped[name], baseline_entries[name])
                    compared += 1
            with self.subTest(shape=shape, verifier=verifier, check="number of entries compared"):
                self.assertEqual(compared, total)

    def test_folder_name_with_a_space(self) -> None:
        self.check_shape(SPACE)

    def test_folder_name_with_non_ascii_letters(self) -> None:
        self.check_shape(NON_ASCII)

    def test_symbolic_link_to_a_plain_copy(self) -> None:
        self.check_shape(SYMLINK)

    def test_plain_copy_given_with_a_trailing_slash(self) -> None:
        self.check_shape(TRAILING_SLASH)

    def test_shapes_are_what_they_say(self) -> None:
        self.assertEqual(set(SHAPES), set(self.arguments) | ({SYMLINK} if self.symlink_refused else set()))
        for shape, argument in self.arguments.items():
            with self.subTest(shape=shape, check="outside the repository's fixtures/"):
                self.assertTrue(os.path.isdir(argument), argument)
                self.assertFalse(os.path.samefile(argument, FIXTURES), argument)
            with self.subTest(shape=shape, check="holds the files of fixtures/"):
                self.assertEqual(sorted(os.listdir(argument)), self.names)
                for name in self.names:
                    copied = Path(argument, name).read_bytes()
                    self.assertEqual(copied, (FIXTURES / name).read_bytes(), f"{name} differs from the committed file")

        with self.subTest(shape=SPACE):
            name = os.path.basename(self.arguments[SPACE])
            self.assertIn(" ", name)
            self.assertFalse(os.path.islink(self.arguments[SPACE]))
        with self.subTest(shape=NON_ASCII):
            name = os.path.basename(self.arguments[NON_ASCII])
            self.assertTrue(any(ord(char) > 0x7F and char.isalpha() for char in name), ascii(name))
            self.assertFalse(os.path.islink(self.arguments[NON_ASCII]))
        with self.subTest(shape=TRAILING_SLASH):
            argument = self.arguments[TRAILING_SLASH]
            self.assertTrue(argument.endswith(os.sep), argument)
            self.assertFalse(argument.endswith(os.sep * 2), argument)
            self.assertFalse(os.path.islink(argument.rstrip(os.sep)))
        with self.subTest(shape=SYMLINK):
            self.skip_unless_made(SYMLINK)
            argument = self.arguments[SYMLINK]
            self.assertTrue(os.path.islink(argument), argument)
            target = Path(argument).parent / SYMLINK_TARGET_NAME
            self.assertFalse(os.path.islink(target), target)
            self.assertTrue(os.path.samefile(argument, target))
            self.assertNotEqual(os.path.basename(argument), target.name)


if __name__ == "__main__":
    unittest.main()
