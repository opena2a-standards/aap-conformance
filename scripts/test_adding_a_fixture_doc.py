#!/usr/bin/env python3
"""Tests that docs/adding-a-fixture.md is linked and names only what the tree has.

The page tells a contributor which script writes the fixtures, which files
change with one and what to run, so a path it names that has moved sends them
looking for a file that is not there. Four checks hold the page:

  - it exists;
  - README.md links it with a relative link;
  - every relative link target, resolved from docs/, and every repository path
    in a code span or a fenced block, resolved from the repository root, exists
    inside the repository;
  - it names the generator, MANIFEST.sha256, conformance.json and
    scripts/schema_validation.py, and gives the unit-test command.

A word in code counts as a repository path when it holds a `/` or ends in one
of FILE_SUFFIXES; `*` in it is a glob that must match something. Whether the
page describes a file correctly is not checked.

Usage:
    python3 scripts/test_adding_a_fixture_doc.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_doc_links as links  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
README = REPO_ROOT / "README.md"
DOC = REPO_ROOT / "docs" / "adding-a-fixture.md"
COMMAND = "python3 -m unittest discover -s scripts -p 'test_*.py'"
REQUIRED = [
    "scripts/generate-fixtures.mjs",
    "MANIFEST.sha256",
    "conformance.json",
    "scripts/schema_validation.py",
    COMMAND,
]
FILE_SUFFIXES = (".json", ".md", ".mjs", ".py", ".sha256", ".txt", ".yml")
SHELL_COMMENT = re.compile(r"(?:^|\s)#.*$", re.MULTILINE)


def code_texts(page: str) -> list[str]:
    """The text of each fenced block, without shell comments, and of each code span in `page`."""
    blocks = [
        SHELL_COMMENT.sub("", "\n".join(match.group(0).splitlines()[1:-1]))
        for match in links.FENCED_BLOCK.finditer(page)
    ]
    spans = [match.group(0).strip("`") for match in links.CODE_SPAN.finditer(links.FENCED_BLOCK.sub("", page))]
    return blocks + spans


def code_paths(page: str) -> list[str]:
    """Each repository path that Markdown `page` names in code, once, in order."""
    paths: dict[str, None] = {}
    for text in code_texts(page):
        # The -p pattern of the unit-test command is relative to scripts/.
        for word in text.replace(COMMAND, "").split():
            word = word.strip("\"'")
            if ("/" in word or word.endswith(FILE_SUFFIXES)) and "://" not in word:
                paths[word] = None
    return list(paths)


def missing_paths(page: str, root: Path = REPO_ROOT) -> list[str]:
    """The paths `page` names in code that match nothing inside `root`."""
    root = root.resolve()
    missing = []
    for name in code_paths(page):
        found = [] if name.startswith("/") else [path.resolve() for path in root.glob(name)]
        if not any(path.is_relative_to(root) and path.exists() for path in found):
            missing.append(name)
    return missing


class AddingAFixtureDocTest(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(DOC.is_file(), "docs/adding-a-fixture.md does not exist")
        self.doc = DOC.read_text(encoding="utf-8")

    def test_readme_links_the_page(self) -> None:
        targets = links.relative_targets(README.read_text(encoding="utf-8"))
        linked = {(REPO_ROOT / links.target_path(target)).resolve() for target in targets}
        self.assertIn(DOC, linked, "README.md has no relative link to docs/adding-a-fixture.md")

    def test_every_relative_link_names_a_file_in_the_tree(self) -> None:
        self.assertTrue(links.relative_targets(self.doc), "no relative link found in the page")
        self.assertEqual(links.dead_targets(DOC), [])

    def test_every_path_in_code_exists_in_the_tree(self) -> None:
        self.assertTrue(code_paths(self.doc), "no repository path found in the page's code")
        self.assertEqual(missing_paths(self.doc), [])

    def test_page_names_the_required_files_and_command(self) -> None:
        code = code_texts(self.doc)
        for name in REQUIRED:
            with self.subTest(name=name):
                self.assertTrue(any(name in text for text in code), f"the page does not name {name} in code")


class MissingPathsTest(unittest.TestCase):
    def test_paths_in_spans_and_blocks_are_checked(self) -> None:
        page = (
            "`README.md` `gone.json` `docs/` [`scripts/gone.py`](x) `scripts/test_*.py` `gone/*.py` `../`\n\n"
            "```bash\nnode gone/run.mjs fixtures   # not/a/path\n```\n"
        )
        self.assertEqual(missing_paths(page), ["gone/run.mjs", "gone.json", "scripts/gone.py", "gone/*.py", "../"])

    def test_other_code_and_prose_are_not_paths(self) -> None:
        page = f"gone.json `verifierState.keys` `https://example.com/x.json`\n\n```bash\n{COMMAND}\n```\n"
        self.assertEqual(code_paths(page), [])


if __name__ == "__main__":
    unittest.main()
