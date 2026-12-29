#!/usr/bin/env python3
"""Tests that Git's line-ending conversion is off for every byte-pinned file.

MANIFEST.sha256 pins the bytes of the fixtures, the test keys and two vendored
schemas. A checkout made with line-ending conversion on (`core.autocrlf`,
common on Windows) writes CRLF where LF was committed in every file Git takes
for text, and the digests then no longer match although nobody changed a file.
The root `.gitattributes` switches conversion off for those files; these tests
hold it to the manifest:

  - `.gitattributes` exists;
  - for every path MANIFEST.sha256 lists, for MANIFEST.sha256 itself and for
    vectors/test-keys.json, the `text` attribute is unset (`-text`, or the
    built-in `binary` macro), which is the state in which Git converts in
    neither direction;
  - none of those files holds a carriage-return byte, so the committed bytes
    are not ones a conversion already rewrote.

`.gitattributes` is read here as Git reads it, without calling git: blank
lines and `#` comments are skipped, the pattern is the first word of a line
and the rest are attributes, a pattern without a slash is matched against the
file's name and one with a slash against its path from the root, a pattern
that names a folder (`fixtures`, `fixtures/`) does not reach the files in it,
and the last line that matches a path and names `text` decides. Where this
reading differs from Git's it is the stricter one, so a line can fail these
tests but never pass them wrongly: a quoted pattern and a macro definition
(`[attr]name`) are read as covering nothing, and patterns are matched
case-sensitively, as Git does without `core.ignorecase`. A `!pattern` line
covers nothing, as in Git. Only the root `.gitattributes` is read.

The rule is also run on temporary copies of the pinned files, where a missing
`.gitattributes`, a pinned path no line covers and a carriage return in a
pinned file must each be reported.

Usage:
    python3 scripts/test_fixture_line_endings.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import conformance_profile as cp  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST = "MANIFEST.sha256"
ATTRIBUTES = ".gitattributes"
TEST_KEYS = "vectors/test-keys.json"
ENTRY_RE = re.compile(r"[0-9a-f]{64}  (\S.*)")
# The characters Git takes for blanks in a .gitattributes line.
BLANK = b" \t\r\n"
# The committed coverage, written out so the copies do not depend on how the
# committed .gitattributes words it.
FULL_COVERAGE = "fixtures/** -text\nvectors/test-keys.json -text\nschemas/vendor/** -text\nMANIFEST.sha256 -text\n"
# (.gitattributes text, path, state of `text`): False is unset (conversion
# off), True is set, None is unspecified and a string is the value given.
# Each row was compared with `git check-attr text` when it was written; the
# three marked "stricter than Git" are the ones where Git gives unset.
STATE_CASES = [
    ("", "fixtures/a.json", None),
    ("fixtures/** -text\n", "fixtures/a.json", False),
    ("fixtures/** -text\n", "fixtures/sub/a.json", False),
    ("fixtures/** -text\n", "other/fixtures/a.json", None),
    ("fixtures/*.json -text\n", "fixtures/a.json", False),
    ("fixtures/*.json -text\n", "fixtures/sub/a.json", None),  # `*` stops at a slash
    ("fixtures/* -text\n", "fixtures/sub/a.json", None),
    ("fixtures -text\n", "fixtures/a.json", None),  # a folder's line does not reach its files
    ("fixtures/ -text\n", "fixtures/a.json", None),
    ("*.json -text\n", "fixtures/a.json", False),  # no slash: matched against the name
    ("*.json -text\n", "MANIFEST.sha256", None),
    ("a.json -text\n", "fixtures/a.json", False),
    ("/a.json -text\n", "fixtures/a.json", None),  # a leading slash anchors to the root
    ("/MANIFEST.sha256 -text\n", "MANIFEST.sha256", False),
    ("**/a.json -text\n", "fixtures/a.json", False),
    ("**/a.json -text\n", "a.json", False),
    ("fixtures/**/a.json -text\n", "fixtures/a.json", False),
    # Stricter than Git where core.ignorecase is on: matched case-sensitively.
    ("FIXTURES/** -text\n", "fixtures/a.json", None),
    ("* -text\n", "fixtures/a.json", False),
    ("fixtures/** binary\n", "fixtures/a.json", False),  # binary is -diff -merge -text
    ("fixtures/** text\n", "fixtures/a.json", True),
    ("fixtures/** text=auto\n", "fixtures/a.json", "auto"),
    ("fixtures/** eol=lf\n", "fixtures/a.json", None),
    ("fixtures/** -diff\n", "fixtures/a.json", None),
    ("fixtures/** !text\n", "fixtures/a.json", None),
    ("fixtures/** -text\n*.json text\n", "fixtures/a.json", True),  # the last matching line decides
    ("*.json text\nfixtures/** -text\n", "fixtures/a.json", False),
    ("fixtures/** -text\n*.json !text\n", "fixtures/a.json", None),
    ("fixtures/** -text\n*.json eol=lf\n", "fixtures/a.json", False),  # a line that does not name text leaves it
    ("fixtures/** text -text\n", "fixtures/a.json", False),  # the last word of a line decides
    ("fixtures/** -text text\n", "fixtures/a.json", True),
    ("fixtures/** binary text\n", "fixtures/a.json", True),
    ("fixtures/** text binary\n", "fixtures/a.json", False),
    ("# fixtures/** -text\n", "fixtures/a.json", None),
    ("  \tfixtures/**\t-text\n", "fixtures/a.json", False),  # leading blanks and tabs between words
    ("fixtures/** -text\r\n", "fixtures/a.json", False),
    ("fixtures/**\n", "fixtures/a.json", None),
    ("!fixtures/** -text\n", "fixtures/a.json", None),  # Git ignores a negative pattern
    # Stricter than Git: a quoted pattern and a macro are read as covering nothing.
    ('"fixtures/**" -text\n', "fixtures/a.json", None),
    ("[attr]pinned -text\nfixtures/** pinned\n", "fixtures/a.json", None),
]


def attribute_lines(text: bytes) -> list[tuple[bytes, list[bytes]]]:
    """The (pattern, attribute words) of every line of .gitattributes `text` that can match a file."""
    lines = []
    for raw in text.removeprefix(b"\xef\xbb\xbf").split(b"\n"):
        words = raw.strip(BLANK).split()
        if not words or words[0].startswith((b"#", b'"', b"!", b"[attr]")):
            continue
        lines.append((words[0], words[1:]))
    return lines


def pattern_matches(pattern: bytes, path: bytes) -> bool:
    """Whether .gitattributes `pattern` matches the file at `path` (from the root, `/`-separated)."""
    if pattern.endswith(b"/"):
        return False  # matches folders only, and a folder's attributes do not reach its files
    if b"/" in pattern:
        target = path
        pattern = pattern.removeprefix(b"/")
    else:
        target = path.rsplit(b"/", 1)[-1]
    regex = cp.wildmatch_regex(pattern)
    return regex is not None and regex.fullmatch(target) is not None


def text_state(attributes: bytes, path: str) -> bool | str | None:
    """The state of the `text` attribute that .gitattributes text `attributes` gives `path`.

    False is unset, the state in which Git converts line endings in neither
    direction; True is set; a string is the value of `text=value`; None is
    unspecified, where `core.autocrlf` decides.
    """
    state: bool | str | None = None
    for pattern, words in attribute_lines(attributes):
        if not pattern_matches(pattern, path.encode("utf-8")):
            continue
        for word in words:
            if word in (b"-text", b"binary"):
                state = False
            elif word == b"text":
                state = True
            elif word == b"!text":
                state = None
            elif word.startswith(b"text="):
                state = word.removeprefix(b"text=").decode("utf-8", "replace")
    return state


def pinned_paths(root: Path) -> list[str]:
    """Every path the manifest under `root` lists, the test keys and the manifest itself, sorted."""
    paths = {MANIFEST, TEST_KEYS}
    for number, line in enumerate((root / MANIFEST).read_bytes().decode("utf-8").splitlines(), 1):
        match = ENTRY_RE.fullmatch(line)
        if match is None:
            raise AssertionError(f"{MANIFEST} line {number} is not '<sha256>  <path>': {line!r}")
        paths.add(match[1])
    return sorted(paths)


def uncovered(root: Path) -> list[str]:
    """One line for each pinned path under `root` that .gitattributes does not switch conversion off for."""
    try:
        attributes = (root / ATTRIBUTES).read_bytes()
    except FileNotFoundError:
        return [f"{ATTRIBUTES} is missing, so nothing switches line-ending conversion off"]
    problems = []
    for path in pinned_paths(root):
        state = text_state(attributes, path)
        if state is None:
            problems.append(f"{path}: no line of {ATTRIBUTES} switches line-ending conversion off for it")
        elif state is not False:
            shown = "text" if state is True else f"text={state}"
            problems.append(f"{path}: {ATTRIBUTES} gives it `{shown}`, not `-text`")
    return problems


def with_carriage_return(root: Path) -> list[str]:
    """One line for each pinned file under `root` that holds a carriage-return byte."""
    problems = []
    for path in pinned_paths(root):
        data = (root / path).read_bytes()
        if b"\r" in data:
            problems.append(f"{path}: holds a carriage-return byte, the first at offset {data.index(13)}")
    return problems


class CommittedTreeTest(unittest.TestCase):
    def test_the_manifest_lists_the_fixtures(self) -> None:
        paths = pinned_paths(REPO_ROOT)
        self.assertTrue(any(path.startswith("fixtures/") for path in paths), "MANIFEST.sha256 lists no fixture")
        self.assertGreater(len(paths), 2)

    def test_gitattributes_exists(self) -> None:
        self.assertTrue((REPO_ROOT / ATTRIBUTES).is_file(), f"{ATTRIBUTES} is not a file at the repository root")

    def test_conversion_is_off_for_every_pinned_path(self) -> None:
        found = uncovered(REPO_ROOT)
        self.assertEqual(found, [], "line-ending conversion is not switched off:\n" + "\n".join(found))

    def test_no_pinned_file_holds_a_carriage_return(self) -> None:
        found = with_carriage_return(REPO_ROOT)
        self.assertEqual(found, [], "\n".join(found))


class CopyTest(unittest.TestCase):
    """The rule on temporary copies of the pinned files, outside the repository."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.paths = pinned_paths(REPO_ROOT)
        for path in self.paths:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO_ROOT / path, self.root / path)
        (self.root / ATTRIBUTES).write_text(FULL_COVERAGE, encoding="utf-8")
        self.fixture = next(path for path in self.paths if path.startswith("fixtures/"))

    def test_intact_copy_has_no_problem(self) -> None:
        self.assertEqual(uncovered(self.root), [])
        self.assertEqual(with_carriage_return(self.root), [])

    def test_copy_with_the_committed_gitattributes_has_no_problem(self) -> None:
        shutil.copyfile(REPO_ROOT / ATTRIBUTES, self.root / ATTRIBUTES)
        self.assertEqual(uncovered(self.root), [])

    def test_missing_gitattributes_is_reported(self) -> None:
        (self.root / ATTRIBUTES).unlink()
        self.assertEqual(uncovered(self.root), [f"{ATTRIBUTES} is missing, so nothing switches line-ending conversion off"])

    def test_empty_gitattributes_leaves_every_pinned_path_uncovered(self) -> None:
        (self.root / ATTRIBUTES).write_bytes(b"")
        self.assertEqual(
            uncovered(self.root),
            [f"{path}: no line of {ATTRIBUTES} switches line-ending conversion off for it" for path in self.paths],
        )

    def test_each_dropped_line_leaves_the_paths_it_covered_uncovered(self) -> None:
        lines = FULL_COVERAGE.splitlines()
        prefixes = {"fixtures/**": "fixtures/", "schemas/vendor/**": "schemas/vendor/"}
        for dropped in lines:
            with self.subTest(dropped=dropped):
                pattern = dropped.split()[0]
                (self.root / ATTRIBUTES).write_text(
                    "".join(f"{line}\n" for line in lines if line != dropped), encoding="utf-8"
                )
                expected = [
                    path
                    for path in self.paths
                    if (path.startswith(prefixes[pattern]) if pattern in prefixes else path == pattern)
                ]
                self.assertTrue(expected, f"no pinned path is under {pattern}")
                self.assertEqual(
                    uncovered(self.root),
                    [f"{path}: no line of {ATTRIBUTES} switches line-ending conversion off for it" for path in expected],
                )

    def test_a_pinned_path_outside_the_covered_folders_is_reported(self) -> None:
        (self.root / "extra").mkdir()
        (self.root / "extra" / "pinned.json").write_bytes(b"{}\n")
        with (self.root / MANIFEST).open("ab") as manifest:
            manifest.write(b"0" * 64 + b"  extra/pinned.json\n")
        self.assertEqual(
            uncovered(self.root),
            [f"extra/pinned.json: no line of {ATTRIBUTES} switches line-ending conversion off for it"],
        )

    def test_a_later_line_that_switches_conversion_on_is_reported(self) -> None:
        for line, shown in (("*.json text", "text"), ("*.json text=auto", "text=auto"), ("*.json text eol=crlf", "text")):
            with self.subTest(line=line):
                (self.root / ATTRIBUTES).write_text(f"{FULL_COVERAGE}{line}\n", encoding="utf-8")
                self.assertEqual(
                    uncovered(self.root),
                    [
                        f"{path}: {ATTRIBUTES} gives it `{shown}`, not `-text`"
                        for path in self.paths
                        if path.endswith(".json")
                    ],
                )

    def test_a_carriage_return_in_a_fixture_is_reported(self) -> None:
        data = (self.root / self.fixture).read_bytes()
        (self.root / self.fixture).write_bytes(data.replace(b"\n", b"\r\n"))
        offset = data.index(b"\n")
        self.assertEqual(
            with_carriage_return(self.root),
            [f"{self.fixture}: holds a carriage-return byte, the first at offset {offset}"],
        )

    def test_a_carriage_return_in_the_manifest_is_reported(self) -> None:
        data = (self.root / MANIFEST).read_bytes()
        (self.root / MANIFEST).write_bytes(data.replace(b"\n", b"\r\n"))
        offset = data.index(b"\n")
        self.assertEqual(
            with_carriage_return(self.root),
            [f"{MANIFEST}: holds a carriage-return byte, the first at offset {offset}"],
        )
        # The paths are still the ones the manifest lists, without the carriage return.
        self.assertEqual(pinned_paths(self.root), self.paths)


class TextStateTest(unittest.TestCase):
    def test_state_of_text_is_the_one_git_gives(self) -> None:
        for attributes, path, state in STATE_CASES:
            with self.subTest(attributes=attributes, path=path):
                self.assertEqual(text_state(attributes.encode("utf-8"), path), state)

    def test_a_byte_order_mark_before_the_first_line_is_skipped(self) -> None:
        self.assertIs(text_state(b"\xef\xbb\xbffixtures/** -text\n", "fixtures/a.json"), False)


if __name__ == "__main__":
    unittest.main()
