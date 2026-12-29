#!/usr/bin/env python3
"""Tests that every fixture file name the suite's documents write is a file in fixtures/.

The documents are README.md, COSIGNERS.md and every docs/*.md. Two forms are
collected wherever they stand, in prose, a table, a link or a code block: a
path `fixtures/<name>.json`, and a bare `<name>.json` whose name begins with a
token-kind prefix the fixtures use. A pattern such as `fixtures/{name}.json`
or `fixtures/*.json` names no single file and is not collected, and neither is
a file under another folder, such as a schema under schemas/vendor/.

test_doc_links.py checks the targets of links only, outside code. This file
checks the names themselves.

Usage:
    python3 scripts/test_doc_fixture_mentions.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import re
import shutil
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
KIND_PREFIXES = ("ait-", "cgt-", "da-", "bac-")

FIXTURE_PATH = re.compile(r"(?<![\w-])fixtures/(\w[\w./-]*\.json)(?![\w-])")
BARE_NAME = re.compile(rf"(?<![\w./-])(?:\./)?((?:{'|'.join(KIND_PREFIXES)})[\w.-]*\.json)(?![\w-])")

# (page, bare name) pairs that begin with a token-kind prefix and name a file
# of another repository, not a fixture. Only the bare name on that page is let
# through: `fixtures/<the same name>` is still reported. A name that was ever a
# file in fixtures/ must not be added here.
NOT_FIXTURES = {
    # The row of cgt-general-domain-trust-class-valid says which token file of
    # the spec repo (examples/tokens/) the fixture carries.
    ("docs/scope.md", "cgt-v1.general.json"),
    # The same, in the row of cgt-hybrid-general-domain-trust-class-valid.
    ("docs/scope.md", "cgt-v1.hybrid.general.json"),
}


def documents(root: Path) -> list[Path]:
    """The documents of the tree at `root`."""
    return [root / "README.md", root / "COSIGNERS.md", *sorted((root / "docs").glob("*.md"))]


def fixture_names(page: str, text: str) -> list[str]:
    """The fixture file names `text`, the content of `page`, writes: each once, sorted."""
    bare = {name for name in BARE_NAME.findall(text) if (page, name) not in NOT_FIXTURES}
    return sorted(bare.union(FIXTURE_PATH.findall(text)))


def check_documents(root: Path) -> None:
    """Fail unless the documents at `root` name fixtures, and only ones in fixtures/."""
    # Compared as listed, so a name in the wrong case fails on every file system.
    present = {path.relative_to(FIXTURES).as_posix() for path in FIXTURES.rglob("*") if path.is_file()}
    collected = 0
    missing = []
    for document in documents(root):
        page = document.relative_to(root).as_posix()
        names = fixture_names(page, document.read_text(encoding="utf-8"))
        collected += len(names)
        missing += [f"{page}: {name}" for name in names if name not in present]
    if missing:
        raise AssertionError("fixture names written in a page and not in fixtures/:\n" + "\n".join(missing))
    if not collected:
        raise AssertionError("no fixture name was collected from any page")


class DocFixtureMentionsTest(unittest.TestCase):
    def test_every_fixture_name_in_the_documents_is_in_fixtures(self) -> None:
        check_documents(REPO_ROOT)

    def test_every_fixture_begins_with_a_collected_prefix(self) -> None:
        # Without this, bare names of a new token kind would go unread.
        other = sorted(p.name for p in FIXTURES.glob("*.json") if not p.name.startswith(KIND_PREFIXES))
        self.assertEqual(other, [], "add the prefix of these fixtures to KIND_PREFIXES")


class CopiedDocumentsTest(unittest.TestCase):
    """The same check over a temporary copy of the documents, changed to break it."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "docs").mkdir()
        for document in documents(REPO_ROOT):
            shutil.copyfile(document, self.root / document.relative_to(REPO_ROOT))

    def test_a_made_up_name_fails_with_the_page_and_the_name(self) -> None:
        check_documents(self.root)
        additions = {
            "a path in prose": ("See fixtures/made-up.json.", "made-up.json"),
            "a path in a code block": ("```text\nPASS  fixtures/ait-made-up.json  [ait]\n```", "ait-made-up.json"),
            "a bare name in a table": ("| `da-made-up.json` | text |", "da-made-up.json"),
            "a link": ("[text](../fixtures/bac-made-up.json#L1)", "bac-made-up.json"),
            "a name in the wrong case": ("`fixtures/AIT-compact-valid.json`", "AIT-compact-valid.json"),
            "a spec repo name as a path": ("`fixtures/cgt-v1.general.json`", "cgt-v1.general.json"),
        }
        for document in documents(self.root):
            page = document.relative_to(self.root).as_posix()
            original = document.read_text(encoding="utf-8")
            for form, (addition, name) in additions.items():
                with self.subTest(page=page, form=form):
                    document.write_text(f"{original}\n{addition}\n", encoding="utf-8")
                    with self.assertRaises(AssertionError) as caught:
                        check_documents(self.root)
                    self.assertEqual(str(caught.exception).splitlines()[1:], [f"{page}: {name}"])
            document.write_text(original, encoding="utf-8")

    def test_documents_that_name_no_fixture_fail(self) -> None:
        for document in documents(self.root):
            document.write_text("No name here.\n", encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "no fixture name was collected"):
            check_documents(self.root)


class FixtureNamesTest(unittest.TestCase):
    def test_patterns_and_files_of_other_folders_are_not_collected(self) -> None:
        text = (
            "`fixtures/{name}.json` `fixtures/${name}.json` `fixtures/<name>.json` `fixtures/*.json` `cgt-*.json`\n"
            "`schemas/vendor/x/cgt-claims-v1.schema.json` `vectors/test-keys.json` `conformance.json` `da-x.jsonl`\n"
        )
        self.assertEqual(fixture_names("README.md", text), [])

    def test_a_spec_repo_name_is_let_through_on_its_page_only(self) -> None:
        text = "the spec repo's current `cgt-v1.general.json`\n"
        self.assertEqual(fixture_names("docs/scope.md", text), [])
        self.assertEqual(fixture_names("README.md", text), ["cgt-v1.general.json"])


if __name__ == "__main__":
    unittest.main()
