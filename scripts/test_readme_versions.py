#!/usr/bin/env python3
"""Tests that README.md names the Node.js and Python versions CI verifies on.

The README's "Run it" part says which runtimes the suite is verified on, as
"Node.js <major>" and "Python 3.<minor>". Those are the versions the workflows
under .github/workflows/ set up (`node-version` for actions/setup-node,
`python-version` for actions/setup-python), so every version the README names
must be one a workflow sets up. When CI moves to other versions the README
sentence fails here until it follows.

The tests read files only: they need neither node nor the verifiers'
dependencies.

Usage:
    python3 scripts/test_readme_versions.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
README = REPO_ROOT / "README.md"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
README_NODE = re.compile(r"Node\.js ([0-9]+)")
README_PYTHON = re.compile(r"Python (3\.[0-9]+)")
# `node-version: "22"`, `python-version: [3.11, "3.12"]`, or the key alone
# with a block list on the lines after it. `node-version-file:` does not match.
KEY = re.compile(r"^\s*(?:-\s+)?(node|python)-version\s*:(.*)$")
ITEM = re.compile(r"^\s*-\s+(.*)$")
NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)*")


def without_comment(line: str) -> str:
    """`line` up to a YAML comment (a `#` at the start or after whitespace)."""
    return re.split(r"(?:^|\s)#", line, maxsplit=1)[0]


def normalise(runtime: str, version: str) -> str | None:
    """A workflow version in the README's form: "22.x" is 22, "3.12.4" is 3.12."""
    parts = version.split(".")
    if runtime == "node":
        return parts[0]
    return ".".join(parts[:2]) if len(parts) >= 2 else None


def workflow_versions(text: str) -> dict[str, set[str]]:
    """The Node majors and Python 3.x minors that the workflow `text` sets up."""
    found: dict[str, set[str]] = {"node": set(), "python": set()}
    block: str | None = None  # the runtime whose block list is being read
    for raw in text.splitlines():
        line = without_comment(raw)
        if not line.strip():
            continue
        key = KEY.match(line)
        if key:
            runtime, value = key.group(1), key.group(2).strip()
            block = None if value else runtime
        elif block and ITEM.match(line):
            runtime, value = block, ITEM.match(line).group(1)
        else:
            block = None
            continue
        for number in NUMBER.findall(value):
            version = normalise(runtime, number)
            if version:
                found[runtime].add(version)
    return found


def all_workflow_versions() -> dict[str, set[str]]:
    """The versions every workflow file under .github/workflows/ sets up."""
    found: dict[str, set[str]] = {"node": set(), "python": set()}
    for path in sorted(WORKFLOWS.iterdir()):
        if path.suffix not in {".yml", ".yaml"}:
            continue
        for runtime, versions in workflow_versions(path.read_text(encoding="utf-8")).items():
            found[runtime] |= versions
    return found


class WorkflowVersionsTest(unittest.TestCase):
    """The reader of the workflow text, on the forms a workflow can take."""

    def test_scalar_values(self) -> None:
        text = 'with:\n  node-version: "22"\nwith:\n  python-version: \'3.12\'\n'
        self.assertEqual(workflow_versions(text), {"node": {"22"}, "python": {"3.12"}})

    def test_longer_versions_are_cut_to_the_readme_form(self) -> None:
        text = "node-version: 22.11.0\nnode-version: 20.x\npython-version: 3.12.4\n"
        self.assertEqual(workflow_versions(text), {"node": {"20", "22"}, "python": {"3.12"}})

    def test_inline_and_block_lists(self) -> None:
        text = (
            "matrix:\n"
            "  node-version: [20, 22]\n"
            "  python-version:\n"
            '    - "3.11"\n'
            '    - "3.13"\n'
            "  os: [ubuntu-24.04]\n"
        )
        self.assertEqual(workflow_versions(text), {"node": {"20", "22"}, "python": {"3.11", "3.13"}})

    def test_comments_and_other_keys_are_not_versions(self) -> None:
        text = (
            '# node-version: "18"\n'
            'node-version: "22"  # was 20\n'
            "node-version-file: .nvmrc\n"
            "runs-on: ubuntu-24.04\n"
            "- uses: actions/setup-python@v5\n"
        )
        self.assertEqual(workflow_versions(text), {"node": {"22"}, "python": set()})


class ReadmeVersionsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.readme = README.read_text(encoding="utf-8")
        self.ci = all_workflow_versions()

    def test_workflows_set_up_both_runtimes(self) -> None:
        self.assertTrue(self.ci["node"], "no workflow under .github/workflows sets a node-version")
        self.assertTrue(self.ci["python"], "no workflow under .github/workflows sets a python-version")

    def test_readme_names_a_node_version_ci_sets_up(self) -> None:
        named = README_NODE.findall(self.readme)
        self.assertTrue(named, 'README.md names no "Node.js <major>" version')
        for version in named:
            with self.subTest(version=version):
                self.assertIn(
                    version,
                    self.ci["node"],
                    f"README.md says Node.js {version}, but the workflows set up Node {sorted(self.ci['node'])}",
                )

    def test_readme_names_a_python_version_ci_sets_up(self) -> None:
        named = README_PYTHON.findall(self.readme)
        self.assertTrue(named, 'README.md names no "Python 3.<minor>" version')
        for version in named:
            with self.subTest(version=version):
                self.assertIn(
                    version,
                    self.ci["python"],
                    f"README.md says Python {version}, but the workflows set up Python {sorted(self.ci['python'])}",
                )


if __name__ == "__main__":
    unittest.main()
