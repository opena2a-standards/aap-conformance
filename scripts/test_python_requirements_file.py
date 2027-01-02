#!/usr/bin/env python3
"""Tests that verifiers/python/requirements.txt names only index packages the verifier imports.

The README has a reader run `pip install -r verifiers/python/requirements.txt`.
Besides names, pip accepts in such a file options that change where it fetches
from, addresses and folders. These tests hold the file to three rules:

- every line that is neither blank nor a comment is one requirement: a
  distribution's name, with optional extras, version specifier and environment
  marker. Anything else is reported: an option, a direct reference
  (`name @ url`), an address, a path, the name of an archive file. The form is
  a list of what is allowed, so an option pip gains later is reported as well.
  `--hash` on a requirement and a `--require-hashes` line are allowed, as they
  only narrow what pip accepts;
- no distribution is named twice, also not under two markers. Case, and the
  choice of `-`, `_` and `.`, do not matter;
- every named distribution is installed for the interpreter that runs the test,
  whatever its marker says, and provides a top-level module that a .py file
  under verifiers/python/ imports.

Lines are joined at a closing backslash and comments are cut as pip does it.
That the file covers every import, the other direction of the last rule, is the
subject of test_python_requirements_cover_imports.py, whose reading of the
import statements is used here.

They need the Python verifier's dependencies (verifiers/python/requirements.txt)
installed for the interpreter that runs them. They do not run pip, use no
network and write nothing.

Usage:
    python3 scripts/test_python_requirements_file.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import re
import sys
import unittest
from collections.abc import Iterator, Set
from importlib.metadata import PackageNotFoundError, distribution, packages_distributions
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_python_requirements_cover_imports as cover  # noqa: E402

COMMENT = re.compile(r"(^|\s+)#.*$")
HASHES = re.compile(r"(?:\s+--hash(?:=|\s+)(?:sha256|sha384|sha512):[0-9a-fA-F]+)+$")

NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
VERSION = r"(?:===|~=|==|!=|<=|>=|<|>)\s*[A-Za-z0-9][A-Za-z0-9._*+!-]*"
VERSIONS = rf"{VERSION}(?:\s*,\s*{VERSION})*"
REQUIREMENT = re.compile(
    rf"(?P<name>{NAME})\s*(?P<extras>\[\s*(?:{NAME}(?:\s*,\s*{NAME})*)?\s*\])?"
    rf"\s*(?P<versions>{VERSIONS}|\(\s*{VERSIONS}\s*\))?\s*(?:;(?P<marker>.*))?"
)

# The quoted value of a marker has no space, `/`, `:` or `$`, so that no
# option, address or environment variable can stand in it.
MARKER_VALUE = r"""(?:"[A-Za-z0-9._*+!-]*"|'[A-Za-z0-9._*+!-]*')"""
MARKER_VARIABLE = (
    r"(?:python_version|python_full_version|os_name|sys_platform|platform_(?:release|system|version|machine"
    r"|python_implementation)|implementation_(?:name|version)|extra)"
)
MARKER_OPERATOR = r"\s*(?:===|~=|==|!=|<=|>=|<|>|\bnot\s+in\b|\bin\b)\s*"
MARKER_COMPARISON = re.compile(
    rf"{MARKER_VARIABLE}{MARKER_OPERATOR}{MARKER_VALUE}|{MARKER_VALUE}{MARKER_OPERATOR}{MARKER_VARIABLE}"
)

# pip takes a requirement that ends in one of these for a file, `name.zip` and
# `name==1.zip` alike.
ARCHIVE_ENDINGS = (
    ".whl", ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz",
    ".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma",
)


def logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Each line pip acts on, with the number of the line it starts at.

    A line that ends in a backslash goes on in the next one, unless it is a
    comment; comments are cut after the joining, and blank lines are left out.
    """
    joined: list[str] = []
    start = 0
    # The empty line at the end closes a last line that ends in a backslash.
    for number, line in enumerate([*text.splitlines(), ""], start=1):
        if not joined:
            start = number
        comment = COMMENT.match(line)
        if line.endswith("\\") and not comment:
            joined.append(line.strip("\\"))
            continue
        joined.append(f" {line}" if comment else line)
        whole = COMMENT.sub("", "".join(joined)).strip()
        joined = []
        if whole:
            yield start, whole


def is_marker(text: str) -> bool:
    """Whether `text` is comparisons joined by `and`, `or` and parentheses."""
    # No marker has an `@`, so it can stand for a comparison that was read. What
    # two of them or a pair of parentheses hold together is one again.
    if "@" in text:
        return False
    previous, rest = None, MARKER_COMPARISON.sub(" @ ", text)
    while rest != previous:
        previous, rest = rest, re.sub(r"\(\s*@\s*\)|@\s+(?:and|or)\s+@", " @ ", rest)
    return rest.strip() == "@"


def read_requirement(line: str) -> tuple[str | None, str]:
    """The distribution a logical line names and "", or None and what is wrong with the line."""
    if line.startswith("-"):
        return None, "is an option"
    if "://" in line:
        return None, "holds an address"
    requirement = HASHES.sub("", line)
    match = REQUIREMENT.fullmatch(requirement)
    if match is None or (match["marker"] is not None and not is_marker(match["marker"])):
        return None, "is not a name with extras, a version specifier and a marker"
    if (match["name"] + (match["versions"] or "")).lower().endswith(ARCHIVE_ENDINGS):
        return None, "is read as an archive file"
    return match["name"], ""


def modules_of(name: str) -> set[str] | None:
    """The top-level modules the distribution `name` provides, or None if it is not installed."""
    try:
        distribution(name)
    except PackageNotFoundError:
        return None
    wanted = cover.normalised(name)
    return {
        module
        for module, providers in packages_distributions().items()
        if wanted in map(cover.normalised, providers)
    }


def faults(text: str, imported: Set[str]) -> list[str]:
    """Every fault of every rule in a requirements file that holds `text`.

    `imported` is the top-level modules the code the file is for imports. An
    empty list says that the file is clean.
    """
    found = []
    first_named: dict[str, int] = {}
    for number, line in logical_lines(text):
        if line == "--require-hashes":
            continue
        name, wrong = read_requirement(line)
        if name is None:
            found.append(f"line {number}: {line!r} {wrong}")
            continue
        key = cover.normalised(name)
        if key in first_named:
            found.append(f"line {number}: {name} is named on line {first_named[key]} already")
            continue
        first_named[key] = number
        modules = modules_of(name)
        if modules is None:
            found.append(f"line {number}: {name} is not installed")
        elif not modules & imported:
            found.append(f"line {number}: {name} provides no module that is imported")
    return found


# A requirement that is sound by itself, and the module it provides.
SOUND = "cryptography>=42.0.0"
IMPORTED = frozenset({"cryptography"})
HASH = "--hash=sha256:" + "0a" * 32


class PlantedFaultsTest(unittest.TestCase):
    """The rules, on requirement files made here."""

    def assert_each_reported(self, lines: tuple[str, ...], wrong: str) -> None:
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(faults(f"{SOUND}\n{line}\n", IMPORTED), [f"line 2: {line!r} {wrong}"])

    def test_an_index_or_link_option(self) -> None:
        self.assert_each_reported(
            (
                "--extra-index-url https://example.invalid/simple",
                "--extra-index-url=https://example.invalid/simple",
                "--index-url https://example.invalid/simple",
                "-i https://example.invalid/simple",
                "--no-index",
                "--find-links ./wheels",
                "-f ./wheels",
                "--trusted-host example.invalid",
            ),
            "is an option",
        )

    def test_an_editable_install(self) -> None:
        self.assert_each_reported(
            ("-e .", "-e ./local", "--editable ./local", "-e git+https://example.invalid/a.git#egg=a"),
            "is an option",
        )

    def test_another_requirements_or_constraints_file(self) -> None:
        self.assert_each_reported(
            ("-r other.txt", "-rother.txt", "--requirement other.txt", "-c other.txt", "--constraint=other.txt"),
            "is an option",
        )

    def test_any_other_option(self) -> None:
        self.assert_each_reported(
            (
                "--pre",
                "--no-binary :all:",
                "--only-binary=:all:",
                "--prefer-binary",
                "--use-feature=made-up",
                "--made-up",
                "--require-hashes --pre",
                HASH,
            ),
            "is an option",
        )

    def test_a_direct_reference_or_an_address(self) -> None:
        self.assert_each_reported(
            (
                "dilithium-py @ https://example.invalid/dilithium_py-1.5.1.tar.gz",
                "dilithium-py@https://example.invalid/dilithium_py-1.5.1.tar.gz",
                "dilithium-py @ git+https://example.invalid/dilithium-py.git@main",
                "https://example.invalid/dilithium_py-1.5.1.tar.gz",
                "git+ssh://git@example.invalid/dilithium-py.git",
                "file:///tmp/dilithium-py",
                'dilithium-py; os_name == "https://example.invalid"',
            ),
            "holds an address",
        )

    def test_a_local_path(self) -> None:
        self.assert_each_reported(
            (
                ".",
                "./dilithium-py",
                "../dilithium-py",
                "/opt/dilithium-py",
                "vendor/dilithium-py",
                "vendor\\dilithium-py",
                "./dilithium_py-1.5.1.tar.gz",
                "dilithium-py @ file:dilithium-py",
                "git+git@example.invalid:dilithium-py.git",
            ),
            "is not a name with extras, a version specifier and a marker",
        )

    def test_an_archive_file(self) -> None:
        self.assert_each_reported(
            (
                "dilithium_py-1.5.1-py3-none-any.whl",
                "dilithium_py-1.5.1.tar.gz",
                "dilithium_py.ZIP",
                "dilithium_py.zip[extra]",
                "dilithium_py==1.zip",
            ),
            "is read as an archive file",
        )

    def test_a_line_that_is_more_or_less_than_one_requirement(self) -> None:
        self.assert_each_reported(
            (
                "dilithium-py --pre",
                "dilithium-py --index-url example.invalid",
                f"dilithium-py {HASH} --pre",
                "dilithium-py --hash=md5:0a",
                "dilithium-py cffi",
                "dilithium-py, cffi",
                "dilithium-py >=",
                "dilithium-py 1.4",
                "dilithium-py>=${VERSION}",
                "${NAME}",
                "dilithium-py;",
                "dilithium-py; @",
                "dilithium-py; os_name == 'a' and",
                "dilithium-py; made_up == '1'",
                "dilithium-py; os_name == '${NAME}'",
                "dilithium-py; os_name == 'a' os_name == 'b'",
                "dilithium-py; (os_name == 'a'",
                "dilithium-py; os_name == 'a' --pre",
            ),
            "is not a name with extras, a version specifier and a marker",
        )

    def test_an_option_split_over_lines(self) -> None:
        for text in ("-r \\\nother.txt\n", "\\\n-r other.txt\n", "\\-r other.txt\\\n"):
            with self.subTest(text=text):
                self.assertEqual(faults(text, IMPORTED), ["line 1: '-r other.txt' is an option"])

    def test_a_duplicated_name(self) -> None:
        imported = {"cryptography", "dilithium_py"}
        for name in ("dilithium-py", "dilithium_py", "Dilithium.Py", "DILITHIUM-_.py"):
            with self.subTest(name=name):
                self.assertEqual(
                    faults(f"dilithium-py>=1.4\n{SOUND}\n{name}; python_version < '3'\n", imported),
                    [f"line 3: {name} is named on line 1 already"],
                )

    def test_a_name_nothing_imports(self) -> None:
        self.assertEqual(
            faults(f"{SOUND}\ndilithium-py>=1.4\n", IMPORTED),
            ["line 2: dilithium-py provides no module that is imported"],
        )

    def test_a_name_that_is_not_installed(self) -> None:
        # Also if a module of that very name is imported.
        name = "made-up-name-of-this-test"
        self.assertEqual(
            faults(f"{SOUND}\n{name}\n", IMPORTED | {name, name.replace("-", "_")}),
            [f"line 2: {name} is not installed"],
        )

    def test_every_fault_is_reported(self) -> None:
        text = f"--pre\n{SOUND}\n# a comment\n\n./local\ncryptography\n"
        self.assertEqual([line.split(":")[0] for line in faults(text, IMPORTED)], ["line 1", "line 5", "line 6"])


class SoundFilesTest(unittest.TestCase):
    """What the rules let through."""

    def test_forms_of_one_requirement(self) -> None:
        for line in (
            "cryptography",
            "  Cryptography  ",
            "cryptography==42.*",
            "cryptography >= 42.0.0, < 99, != 43.0.0",
            "cryptography (>=42.0.0)",
            "cryptography[ssh]>=42.0.0",
            "cryptography [ssh, made-up] ~= 42.0",
            "cryptography===42.0.0+local.1",
            "cryptography; python_version >= '3.12'",
            'cryptography>=42 ; (os_name == "posix" or "win" in sys_platform) and extra not in "a"',
            "cryptography>=42.0.0  # see https://example.invalid/ and -r other.txt",
            f"cryptography==42.0.0 {HASH}",
            f"cryptography==42.0.0; os_name == 'posix' {HASH} {HASH}",
            f"cryptography==42.0.0 \\\n    {HASH} \\\n    {HASH}",
            f"--require-hashes\ncryptography==42.0.0 {HASH}",
        ):
            with self.subTest(line=line):
                self.assertEqual(faults(f"{line}\n", IMPORTED), [])

    def test_comments_and_blank_lines(self) -> None:
        text = f"# --pre\n\n   \n  # -r other.txt \\\n{SOUND}\n#https://example.invalid/\n"
        self.assertEqual(faults(text, IMPORTED), [])


class PythonRequirementsFileTest(unittest.TestCase):
    """The requirements file and the verifier of the repository."""

    def setUp(self) -> None:
        self.text = cover.REQUIREMENTS.read_text(encoding="utf-8")
        self.imported = cover.third_party_modules(cover.VERIFIER_DIR)

    def test_the_file_is_clean(self) -> None:
        found = faults(self.text, self.imported)
        self.assertEqual(found, [], "verifiers/python/requirements.txt breaks a rule:\n  " + "\n  ".join(found))

    def test_the_check_is_not_empty(self) -> None:
        lines = list(logical_lines(self.text))
        self.assertTrue(lines, "verifiers/python/requirements.txt names nothing")
        # With nothing imported, every requirement of the file is reported.
        found = faults(self.text, frozenset())
        self.assertEqual(
            [line.split(":")[0] for line in found],
            [f"line {number}" for number, line in lines if line != "--require-hashes"],
        )


if __name__ == "__main__":
    unittest.main()
