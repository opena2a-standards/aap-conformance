#!/usr/bin/env python3
"""Tests that verifiers/python/requirements.txt covers the Python verifier's imports.

The README has a reader run `pip install -r verifiers/python/requirements.txt`
and then the verifier. The environment the repository's own checks run in holds
more than that file names (jsonschema, for the schema check), so an import the
file does not cover would work there and fail for the reader.

Every .py file under verifiers/python/ is parsed, not run, and every import
statement in it counts, wherever it stands: in a function, in a `try` block or
at the top. Modules of the standard library and modules that are files or
packages of verifiers/python/ itself are left out. Each of the others has to be
provided by a distribution that requirements.txt names. Which distribution
provides a module is read from the metadata of the installed ones, so a module
that no installed distribution provides is reported too. A distribution that is
present only because a named one depends on it is not named, and is reported.

Names are compared with case, and the characters `-`, `_` and `.`, made not to
matter. Versions, extras and environment markers are not compared. A module
loaded by a call (`importlib.import_module`) is not seen.

They need the Python verifier's dependencies (verifiers/python/requirements.txt)
installed for the interpreter that runs them, and use no network.

Usage:
    python3 scripts/test_python_requirements_cover_imports.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import ast
import re
import sys
import tempfile
import unittest
from collections.abc import Iterable, Mapping
from importlib.metadata import packages_distributions
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER_DIR = REPO_ROOT / "verifiers" / "python"
REQUIREMENTS = VERIFIER_DIR / "requirements.txt"
# The name a requirement line starts with, and what may follow it: an extra, a
# version specifier, a marker, a URL or the end. An option line (`-r other.txt`)
# and a bare path or URL do not match.
REQUIREMENT_NAME = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:$|[\[(<>=!~;@\\])")


def normalised(name: str) -> str:
    """`name` with case and the choice of `-`, `_` and `.` made not to matter."""
    return re.sub(r"[-_.]+", "-", name).lower()


def required_distributions(text: str) -> set[str]:
    """The normalised names of the distributions a requirements file names."""
    names = set()
    for line in text.splitlines():
        match = REQUIREMENT_NAME.match(re.sub(r"(^|\s)#.*", "", line).strip())
        if match:
            names.add(normalised(match.group(1)))
    return names


def imported_modules(source: str | bytes, filename: str = "<source>") -> set[str]:
    """The top-level name of every module `source` imports, wherever it does so.

    A relative import names a module of the same package, so it is left out.
    """
    names = set()
    for node in ast.walk(ast.parse(source, filename)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


def third_party_modules(folder: Path) -> set[str]:
    """The modules the .py files under `folder` import from outside it and the standard library."""
    imported = set()
    local = set()
    for path in folder.rglob("*.py"):
        imported |= imported_modules(path.read_bytes(), str(path))
        # x.py and x/y.py both make `x` importable from `folder`.
        local.add(path.relative_to(folder).with_suffix("").parts[0])
    return imported - local - sys.stdlib_module_names


def uncovered(
    modules: Iterable[str], required: Iterable[str], providers: Mapping[str, Iterable[str]]
) -> list[str]:
    """Every module of `modules` that no distribution named in `required` provides.

    `providers` maps a module to the distributions that provide it, as
    importlib.metadata.packages_distributions() does. Several can share one
    module (a namespace package): naming one of them is enough. Each line
    starts with the name of the module it is about. An empty list says that
    every module is covered.
    """
    required = {normalised(name) for name in required}
    found = []
    for module in sorted(modules):
        distributions = sorted(set(providers.get(module, ())))
        if not distributions:
            found.append(f"{module}: no installed distribution provides it")
        elif not any(normalised(name) in required for name in distributions):
            found.append(f"{module}: provided by {' or '.join(distributions)}, which is not named")
    return found


class UncoveredTest(unittest.TestCase):
    """The comparison, on names made here."""

    def test_a_made_up_import_with_no_requirements_is_reported(self) -> None:
        self.assertEqual(
            uncovered({"made_up"}, [], {"made_up": ["Made-Up-Dist"]}),
            ["made_up: provided by Made-Up-Dist, which is not named"],
        )

    def test_a_module_nothing_installed_provides_is_reported(self) -> None:
        self.assertEqual(
            uncovered({"made_up"}, ["made-up"], {}),
            ["made_up: no installed distribution provides it"],
        )

    def test_a_named_distribution_covers_its_module(self) -> None:
        for name in ("Made-Up.Dist", "made_up_dist", "MADE.UP-DIST"):
            with self.subTest(name=name):
                self.assertEqual(uncovered({"module"}, [name], {"module": ["made-up-dist"]}), [])

    def test_one_of_several_providers_is_enough(self) -> None:
        providers = {"shared": ["one", "two"]}
        self.assertEqual(uncovered({"shared"}, ["two"], providers), [])
        self.assertEqual(
            uncovered({"shared"}, ["three"], providers),
            ["shared: provided by one or two, which is not named"],
        )


class ReadingTest(unittest.TestCase):
    """The reading of requirement lines and of import statements, on text made here."""

    def test_requirement_lines(self) -> None:
        text = (
            "# a comment naming nothing\n"
            "\n"
            "plain\n"
            "Under_Score.dot>=1.0,<2  # commented-out\n"
            "extras[one,two]==1.0\n"
            "marked; python_version < '3.11'\n"
            "  spaced ~= 1.4\n"
            "linked @ https://example.invalid/linked.whl#egg=other\n"
            "#disabled>=1\n"
            "-r another.txt\n"
            "https://example.invalid/bare.whl\n"
        )
        self.assertEqual(
            required_distributions(text),
            {"plain", "under-score-dot", "extras", "marked", "spaced", "linked"},
        )

    def test_imports_are_found_wherever_they_stand(self) -> None:
        source = (
            "import top.inner as renamed, second\n"
            "from third.inner import name\n"
            "from . import sibling\n"
            "from .relative import name\n"
            "try:\n"
            "    import tried\n"
            "except ImportError:\n"
            "    import fallback\n"
            "def function():\n"
            "    from inside import name\n"
            "text = 'import quoted'\n"
        )
        self.assertEqual(
            imported_modules(source),
            {"top", "second", "third", "tried", "fallback", "inside"},
        )

    def test_standard_and_local_modules_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "package").mkdir()
            (folder / "main.py").write_text(
                "from __future__ import annotations\nimport json, os.path, helper, package.part, outside\n",
                encoding="utf-8",
            )
            (folder / "helper.py").write_text("", encoding="utf-8")
            (folder / "package" / "part.py").write_text("import nested_outside\n", encoding="utf-8")
            self.assertEqual(third_party_modules(folder), {"outside", "nested_outside"})


class PythonRequirementsCoverImportsTest(unittest.TestCase):
    """The verifier and the requirements file of the repository."""

    def setUp(self) -> None:
        self.modules = third_party_modules(VERIFIER_DIR)
        self.required = required_distributions(REQUIREMENTS.read_text(encoding="utf-8"))
        self.providers = packages_distributions()

    def test_the_requirements_cover_every_import(self) -> None:
        found = uncovered(self.modules, self.required, self.providers)
        self.assertEqual(
            found,
            [],
            "verifiers/python/ imports modules that verifiers/python/requirements.txt does not cover:\n  "
            + "\n  ".join(found),
        )

    def test_the_comparison_is_not_empty(self) -> None:
        self.assertTrue(self.modules, "no third-party import was found under verifiers/python/")
        # With nothing required, every one of those imports is reported.
        found = uncovered(self.modules, [], self.providers)
        self.assertEqual([line.split(":", 1)[0] for line in found], sorted(self.modules))


if __name__ == "__main__":
    unittest.main()
