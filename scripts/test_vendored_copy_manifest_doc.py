#!/usr/bin/env python3
"""Tests that the manifest check of docs/using-the-fixtures.md passes and fails as it says.

The page gives, in one fenced `bash` block, the command an adopter runs from
the root of a copy of this repository to check the files MANIFEST.sha256 lists
against their recorded digests. These tests take the command from the page and
check that:

  - the page holds exactly one fenced `bash` block that reads MANIFEST.sha256;
  - run in the root of the committed tree, the command exits 0 and prints only
    the count of files the manifest lists;
  - run in a temporary copy of the manifest and the files it lists, it exits 0
    while the copy is intact, and 1, naming the file and no other, once one
    byte of one fixture is changed or one fixture is removed;
  - run where the manifest is absent or empty, it does not pass.

test_manifest_pins.py holds the manifest to the committed bytes by itself; this
file holds the command the page gives. The copies are made in a temporary
folder outside the repository.

Usage:
    python3 scripts/test_vendored_copy_manifest_doc.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_how_it_works_python_example as example  # noqa: E402
import test_manifest_pins as pins  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
DOC = REPO_ROOT / "docs" / "using-the-fixtures.md"
MANIFEST = "MANIFEST.sha256"


def manifest_command(page: str) -> str:
    """The one fenced `bash` block of Markdown `page` that reads the manifest."""
    blocks = [body for info, body in example.fenced_blocks(page) if info == "bash" and MANIFEST in body]
    if len(blocks) != 1:
        raise AssertionError(f"the page holds {len(blocks)} fenced bash blocks that name {MANIFEST}, not exactly one")
    return blocks[0]


def run_command(command: str, root: Path) -> subprocess.CompletedProcess[str]:
    """Run shell text `command` in the folder `root`, as a reader who pastes it there does."""
    return subprocess.run(
        ["sh", "-c", command], cwd=root, capture_output=True, text=True, encoding="utf-8", timeout=60
    )


class VendoredCopyManifestDocTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.command = manifest_command(DOC.read_text(encoding="utf-8"))
        cls.names = [name for _, name in pins.manifest_entries()]
        cls.fixture = next(name for name in cls.names if name.startswith("fixtures/"))

    def copy(self) -> Path:
        """A temporary folder that holds the manifest and the files it lists, and nothing else."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name in (MANIFEST, *self.names):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO_ROOT / name, root / name)
        return root

    def assert_passes(self, root: Path) -> None:
        proc = run_command(self.command, root)
        self.assertEqual(proc.returncode, 0, example.report(proc))
        self.assertEqual(proc.stderr, "", example.report(proc))
        self.assertEqual(proc.stdout, f"{len(self.names)} files checked, 0 failed\n", example.report(proc))

    def assert_reports(self, root: Path, line: str) -> None:
        proc = run_command(self.command, root)
        self.assertEqual(proc.returncode, 1, example.report(proc))
        self.assertEqual(
            proc.stdout, f"{line}\n{len(self.names)} files checked, 1 failed\n", example.report(proc)
        )

    def test_the_committed_tree_passes(self) -> None:
        self.assert_passes(REPO_ROOT)

    def test_an_intact_copy_passes(self) -> None:
        self.assert_passes(self.copy())

    def test_a_copy_with_one_changed_byte_fails_and_names_the_file(self) -> None:
        root = self.copy()
        path = root / self.fixture
        data = bytearray(path.read_bytes())
        data[len(data) // 2] ^= 1
        path.write_bytes(data)
        self.assert_reports(root, f"CHANGED {self.fixture}")

    def test_a_copy_without_a_listed_file_fails_and_names_the_file(self) -> None:
        root = self.copy()
        (root / self.fixture).unlink()
        self.assert_reports(root, f"MISSING {self.fixture}")

    def test_a_copy_with_no_manifest_or_an_empty_one_is_not_a_pass(self) -> None:
        root = self.copy()
        (root / MANIFEST).write_bytes(b"")
        empty = run_command(self.command, root)
        self.assertEqual(empty.returncode, 1, example.report(empty))
        (root / MANIFEST).unlink()
        absent = run_command(self.command, root)
        self.assertEqual(absent.returncode, 1, example.report(absent))
        self.assertIn(MANIFEST, absent.stderr, example.report(absent))

    def test_a_page_without_exactly_one_manifest_command_is_refused(self) -> None:
        block = f"```bash\ncheck {MANIFEST}\n```\n"
        self.assertEqual(manifest_command(f"```bash\nnpm install\n```\n\n{block}"), f"check {MANIFEST}\n")
        for page in (f"Run `check {MANIFEST}`.\n", "```bash\nnpm install\n```\n", f"{block}\n{block}"):
            with self.subTest(page=page):
                with self.assertRaises(AssertionError):
                    manifest_command(page)


if __name__ == "__main__":
    unittest.main()
