#!/usr/bin/env python3
"""Tests that every relative link in the suite's documents names a file in the tree.

The documents are README.md, COSIGNERS.md and every .md file under docs/. Each
inline link target (`[text](target)`, images included) outside code is read. A
target that begins with http:, https: or mailto:, or that is only a fragment,
is skipped, so nothing here uses the network. Any other target, without its
fragment and query, is resolved from the folder of the document that holds it
and must name an existing file or folder inside the repository.

No other test checks that a document's links resolve, so none of the documents
is left out here. Two checks come near it: test_readme_run_capture.py requires
the README to hold a link to conformance.json, and the root-file rule of
conformance_profile.py --check requires the README to name every root file.
Neither notices a link whose target is gone.

Usage:
    python3 scripts/test_doc_links.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCUMENTS = [REPO_ROOT / "README.md", REPO_ROOT / "COSIGNERS.md", *sorted((REPO_ROOT / "docs").rglob("*.md"))]

# A fenced block, up to its closing fence or the end of the text.
FENCED_BLOCK = re.compile(
    r"^[ \t]*(`{3,}(?=[^`\n]*$)|~{3,})[^\n]*$.*?(?:^[ \t]*\1[`~]*[ \t]*$|\Z)", re.MULTILINE | re.DOTALL
)
# A code span, which does not run past a blank line.
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(?:(?!\n[ \t]*\n).)+?(?<!`)\1(?!`)", re.DOTALL)
# The end of an inline link: `](target)`, the target optionally in angle
# brackets or holding balanced parentheses, optionally followed by a title.
INLINE_LINK = re.compile(
    r"\]\(\s*(?:<([^<>\n]*)>|([^\s()<]*(?:\([^\s()]*\)[^\s()]*)*))"
    r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^()]*\)))?\s*\)"
)
URL_SCHEME = re.compile(r"(?:https?|mailto):", re.IGNORECASE)


def relative_targets(text: str) -> list[str]:
    """The inline link targets of Markdown `text` that name a path, as written, in order."""
    # The link text may itself be a code span, so a span is emptied in place.
    text = CODE_SPAN.sub("", FENCED_BLOCK.sub("", text))
    targets = [angled or bare for angled, bare in INLINE_LINK.findall(text)]
    return [t for t in targets if target_path(t) and not URL_SCHEME.match(t)]


def target_path(target: str) -> str:
    """`target` without its fragment and query, percent-decoded."""
    return unquote(re.split(r"[?#]", target, maxsplit=1)[0])


def dead_targets(document: Path, root: Path = REPO_ROOT) -> list[str]:
    """The relative link targets of `document` that name nothing inside `root`."""
    root = root.resolve()
    dead = []
    for target in relative_targets(document.read_text(encoding="utf-8")):
        path = (document.parent / target_path(target)).resolve()
        if not (path.is_relative_to(root) and path.exists()):
            dead.append(target)
    return dead


class DocLinksTest(unittest.TestCase):
    def test_every_relative_link_names_a_file_in_the_tree(self) -> None:
        for document in DOCUMENTS:
            name = document.relative_to(REPO_ROOT).as_posix()
            with self.subTest(document=name):
                dead = dead_targets(document)
                self.assertEqual(dead, [], f"{name} links to targets not in the repository: {', '.join(dead)}")

    def test_links_are_found_in_the_readme_and_the_docs_pages(self) -> None:
        # Without this, a collection that finds no link would pass the test above.
        self.assertTrue(relative_targets(DOCUMENTS[0].read_text(encoding="utf-8")), "no link found in README.md")
        pages = [d for d in DOCUMENTS if d.parent != REPO_ROOT]
        self.assertTrue(any(relative_targets(p.read_text(encoding="utf-8")) for p in pages), "no link found in docs/")


class DeadTargetsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        (self.root / "docs").mkdir(parents=True)
        (self.root / "good.md").write_text("Good.\n", encoding="utf-8")

    def dead(self, text: str) -> list[str]:
        document = self.root / "docs" / "page.md"
        document.write_text(text, encoding="utf-8")
        return dead_targets(document, self.root)

    def test_only_the_dead_link_is_reported(self) -> None:
        self.assertEqual(self.dead("See [good](../good.md) and [dead](../gone.md).\n"), ["../gone.md"])

    def test_fragment_query_and_title_are_not_part_of_the_path(self) -> None:
        text = (
            "[a](../good.md#part) [b](../good.md?plain=1#L1) [c](../good.md \"Good\") [d](<../good.md>) [e](../docs/)\n"
            "[`f`](../gone.md#part) [g](../gone.md?plain=1) [h](../gone.md \"Gone\") [i](<../gone too.md>)\n"
        )
        self.assertEqual(self.dead(text), ["../gone.md#part", "../gone.md?plain=1", "../gone.md", "../gone too.md"])

    def test_urls_fragments_and_code_are_skipped(self) -> None:
        text = (
            "[a](https://example.com/x.md) [b](http://example.com) [c](mailto:a@example.com) [d](#part)\n"
            "`[e](gone.md)`\n\n```text\n[f](gone.md)\n```\n\n[g](after.md)\n"
        )
        self.assertEqual(self.dead(text), ["after.md"])

    def test_an_existing_file_outside_the_repository_is_dead(self) -> None:
        (self.root.parent / "outside.md").write_text("Outside.\n", encoding="utf-8")
        self.assertEqual(self.dead("[a](../../outside.md)\n"), ["../../outside.md"])


if __name__ == "__main__":
    unittest.main()
