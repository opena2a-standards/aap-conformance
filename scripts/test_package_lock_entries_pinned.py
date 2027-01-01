#!/usr/bin/env python3
"""Tests that every entry of package-lock.json is pinned.

The README's `npm install`, and the `npm ci` of the setup, fetch what the
entries of package-lock.json's `packages` map say: the `resolved` URL of each
is downloaded and its bytes are checked against `integrity`. The root entry
(the one named by the empty string) is the repository itself and is held to
package.json by test_package_lock_root_entry.py. Every other entry decides
bytes a user installs, so each of them must have:

- a `version` that is an exact version: digits.digits.digits with an optional
  pre-release or build suffix, not a range, a tag, a URL or a path;
- a `resolved` value that begins with https://registry.npmjs.org/, not a git
  URL, a tarball path, plain http or another registry;
- an `integrity` value that begins with sha512-;
- no `"link": true`, which would install a folder of the machine instead.

A lock file with no entry besides the root is a fault too: it would pin
nothing.

The tests read package-lock.json only, and plant their faults in copies held
in memory: they run neither node nor npm, use no network and write nothing.

Usage:
    python3 scripts/test_package_lock_entries_pinned.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import copy
import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LOCK = REPO_ROOT / "package-lock.json"
# The name of the root entry in the `packages` map.
ROOT = ""
REGISTRY = "https://registry.npmjs.org/"
INTEGRITY = "sha512-"
# digits.digits.digits, then an optional pre-release and an optional build.
EXACT_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
ABSENT = object()


def written(value: object) -> str:
    """`value` as it reads in a message: its JSON text, or "absent"."""
    return "absent" if value is ABSENT else json.dumps(value, sort_keys=True)


def entry_faults(name: str, entry: object) -> list[str]:
    """Every way the entry `name` of the `packages` map is not pinned."""
    where = f"packages[{json.dumps(name)}]"
    if not isinstance(entry, dict):
        return [f"{where}: the entry is not a JSON object"]
    found = []
    version = entry.get("version", ABSENT)
    if not isinstance(version, str) or not EXACT_VERSION.fullmatch(version):
        found.append(f"{where}: version is {written(version)}, not an exact version (digits.digits.digits)")
    resolved = entry.get("resolved", ABSENT)
    if not isinstance(resolved, str) or not resolved.startswith(REGISTRY):
        found.append(f"{where}: resolved is {written(resolved)}, which does not begin with {REGISTRY}")
    integrity = entry.get("integrity", ABSENT)
    if not isinstance(integrity, str) or not integrity.startswith(INTEGRITY):
        found.append(f"{where}: integrity is {written(integrity)}, which does not begin with {INTEGRITY}")
    link = entry.get("link", ABSENT)
    if link is not ABSENT and link is not False:
        found.append(f"{where}: link is {written(link)}, so the entry is a link and not a registry package")
    return found


def faults(lock: object) -> list[str]:
    """Every way the lock document leaves an installed package unpinned.

    Each line names the entry it is about. An empty list says every entry
    besides the root is pinned, and that there is at least one.
    """
    if not isinstance(lock, dict):
        return ["package-lock.json is not a JSON object"]
    packages = lock.get("packages", ABSENT)
    if not isinstance(packages, dict):
        return ['packages: package-lock.json has no "packages" map (an older lock format)']
    names = [name for name in packages if name != ROOT]
    if not names:
        return ["packages: package-lock.json has no package entry besides the root entry"]
    found = []
    for name in names:
        found.extend(entry_faults(name, packages[name]))
    return found


LOCK_SAMPLE = {
    "name": "sample",
    "version": "1.2.3",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {"name": "sample", "version": "1.2.3", "dependencies": {"@scope/left": "1.0.0"}},
        "node_modules/@scope/left": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/@scope/left/-/left-1.0.0.tgz",
            "integrity": "sha512-bGVmdA==",
            "license": "MIT",
            "dependencies": {"right": "^2.0.0"},
        },
        "node_modules/right": {
            "version": "2.0.1-rc.1+build.5",
            "resolved": "https://registry.npmjs.org/right/-/right-2.0.1-rc.1.tgz",
            "integrity": "sha512-cmlnaHQ=",
        },
    },
}
LEFT = "node_modules/@scope/left"
RIGHT = "node_modules/right"


class FaultsTest(unittest.TestCase):
    """The checking function, on documents made here."""

    def setUp(self) -> None:
        self.lock = copy.deepcopy(LOCK_SAMPLE)
        self.packages = self.lock["packages"]

    def assert_one_fault(self, entry: str, member: str) -> str:
        """Assert the one fault found is about `member` of `entry`; return its line."""
        found = faults(self.lock)
        self.assertEqual(len(found), 1, found)
        self.assertTrue(found[0].startswith(f"packages[{json.dumps(entry)}]: {member} "), found[0])
        return found[0]

    def test_a_pinned_document(self) -> None:
        self.assertEqual(faults(self.lock), [])

    def test_exact_versions(self) -> None:
        for version in ("0.0.0", "10.20.30", "1.2.3-alpha", "1.2.3-rc.1", "1.2.3+build.7", "1.2.3-beta.2+exp.sha"):
            with self.subTest(version=version):
                self.packages[RIGHT]["version"] = version
                self.assertEqual(faults(self.lock), [])

    def test_a_version_that_is_not_exact(self) -> None:
        not_exact = (
            "^2.0.1",
            "~2.0.1",
            ">=2.0.1",
            "2.0.x",
            "2.0",
            "2",
            "*",
            "",
            "latest",
            "v2.0.1",
            "2.0.1 || 3.0.0",
            "2.0.1 - 2.0.5",
            "2.0.1\n",
            "2.0.1-",
            "git+https://github.com/example/right.git#abc123",
            "https://registry.npmjs.org/right/-/right-2.0.1.tgz",
            "file:../right",
            "../right",
            2,
            None,
        )
        for version in not_exact:
            with self.subTest(version=version):
                self.packages[RIGHT]["version"] = version
                self.assertIn(json.dumps(version), self.assert_one_fault(RIGHT, "version"))

    def test_a_version_that_is_absent(self) -> None:
        del self.packages[RIGHT]["version"]
        self.assertIn("absent", self.assert_one_fault(RIGHT, "version"))

    def test_a_resolved_value_that_is_not_the_registry_over_https(self) -> None:
        elsewhere = (
            "http://registry.npmjs.org/right/-/right-2.0.1.tgz",
            "git+https://github.com/example/right.git#abc123",
            "git+ssh://git@github.com/example/right.git#abc123",
            "https://registry.yarnpkg.com/right/-/right-2.0.1.tgz",
            "https://registry.npmjs.org.example.com/right/-/right-2.0.1.tgz",
            "https://registry.npmjs.org",
            "HTTPS://REGISTRY.NPMJS.ORG/right/-/right-2.0.1.tgz",
            " https://registry.npmjs.org/right/-/right-2.0.1.tgz",
            "file:../right-2.0.1.tgz",
            "../right-2.0.1.tgz",
            "",
            True,
            None,
        )
        for resolved in elsewhere:
            with self.subTest(resolved=resolved):
                self.packages[RIGHT]["resolved"] = resolved
                self.assertIn(json.dumps(resolved), self.assert_one_fault(RIGHT, "resolved"))

    def test_a_resolved_value_that_is_absent(self) -> None:
        del self.packages[LEFT]["resolved"]
        self.assertIn("absent", self.assert_one_fault(LEFT, "resolved"))

    def test_an_integrity_value_that_is_not_sha512(self) -> None:
        for integrity in ("sha1-cmlnaHQ=", "sha256-cmlnaHQ=", "SHA512-cmlnaHQ=", "sha512", "cmlnaHQ=", "", 512, None):
            with self.subTest(integrity=integrity):
                self.packages[RIGHT]["integrity"] = integrity
                self.assertIn(json.dumps(integrity), self.assert_one_fault(RIGHT, "integrity"))

    def test_an_integrity_value_that_is_absent(self) -> None:
        del self.packages[LEFT]["integrity"]
        self.assertIn("absent", self.assert_one_fault(LEFT, "integrity"))

    def test_an_entry_that_is_a_link(self) -> None:
        self.packages[RIGHT]["link"] = True
        self.assert_one_fault(RIGHT, "link")

    def test_a_link_as_npm_writes_one(self) -> None:
        self.packages[RIGHT] = {"resolved": "packages/right", "link": True}
        found = faults(self.lock)
        self.assertEqual(len(found), 4, found)
        for line in found:
            self.assertTrue(line.startswith(f'packages["{RIGHT}"]: '), line)

    def test_a_link_that_is_false_is_not_a_link(self) -> None:
        self.packages[RIGHT]["link"] = False
        self.assertEqual(faults(self.lock), [])

    def test_a_link_value_that_is_not_a_boolean(self) -> None:
        for link in ("true", 1, 0, None):
            with self.subTest(link=link):
                self.packages[RIGHT]["link"] = link
                self.assert_one_fault(RIGHT, "link")

    def test_every_fault_of_every_entry_is_reported(self) -> None:
        del self.packages[LEFT]["integrity"]
        self.packages[RIGHT]["version"] = "^2.0.1"
        self.packages[RIGHT]["link"] = True
        found = faults(self.lock)
        self.assertEqual(len(found), 3, found)
        self.assertTrue(found[0].startswith(f'packages["{LEFT}"]: integrity '), found[0])
        self.assertTrue(found[1].startswith(f'packages["{RIGHT}"]: version '), found[1])
        self.assertTrue(found[2].startswith(f'packages["{RIGHT}"]: link '), found[2])

    def test_a_nested_entry_is_checked(self) -> None:
        nested = "node_modules/@scope/left/node_modules/right"
        self.packages[nested] = copy.deepcopy(self.packages[RIGHT])
        self.assertEqual(faults(self.lock), [])
        del self.packages[nested]["integrity"]
        self.assert_one_fault(nested, "integrity")

    def test_the_root_entry_is_not_checked(self) -> None:
        # It has no resolved and no integrity: it is the repository itself.
        self.packages[""] = {"name": "sample", "version": "^1", "link": True}
        self.assertEqual(faults(self.lock), [])

    def test_members_that_do_not_pin_are_not_checked(self) -> None:
        self.packages[LEFT]["dependencies"] = {"right": "*"}
        self.packages[LEFT]["engines"] = {"node": ">=4"}
        self.packages[LEFT]["funding"] = {"url": "http://example.com/"}
        self.assertEqual(faults(self.lock), [])

    def test_an_entry_that_is_not_an_object(self) -> None:
        self.packages[RIGHT] = "2.0.1"
        self.assertEqual(faults(self.lock), [f'packages["{RIGHT}"]: the entry is not a JSON object'])

    def test_a_lock_with_the_root_entry_only(self) -> None:
        del self.packages[LEFT]
        del self.packages[RIGHT]
        found = faults(self.lock)
        self.assertEqual(len(found), 1, found)
        self.assertIn("no package entry besides the root", found[0])
        del self.packages[""]
        self.assertEqual(faults(self.lock), found)

    def test_a_lock_without_a_packages_map(self) -> None:
        old = {"name": "sample", "version": "1.2.3", "lockfileVersion": 1, "dependencies": {}}
        found = faults(old)
        self.assertEqual(len(found), 1, found)
        self.assertIn("older lock format", found[0])
        self.lock["packages"] = []
        self.assertEqual(faults(self.lock), found)

    def test_a_document_that_is_not_an_object(self) -> None:
        self.assertEqual(faults([]), ["package-lock.json is not a JSON object"])


class PackageLockEntriesPinnedTest(unittest.TestCase):
    """package-lock.json of the repository."""

    def setUp(self) -> None:
        self.text = LOCK.read_text(encoding="utf-8")
        self.lock = json.loads(self.text)

    def entries(self) -> list[str]:
        """The names of the entries besides the root, in order."""
        packages = self.lock.get("packages")
        self.assertIsInstance(packages, dict, 'package-lock.json has no "packages" map (an older lock format)')
        return sorted(name for name in packages if name != ROOT)

    def planted(self, name: str) -> tuple[dict, dict]:
        """A copy of the lock document and its entry `name`, to plant a fault in."""
        lock = copy.deepcopy(self.lock)
        return lock, lock["packages"][name]

    def assert_reported(self, lock: dict, name: str, member: str) -> str:
        """Assert the one fault of `lock` is about `member` of `name`; return its line."""
        found = faults(lock)
        self.assertEqual(len(found), 1, found)
        self.assertTrue(found[0].startswith(f"packages[{json.dumps(name)}]: {member} "), found[0])
        return found[0]

    def test_the_lock_has_an_entry_besides_the_root(self) -> None:
        self.assertTrue(self.entries(), "package-lock.json has no package entry besides the root entry")

    def test_every_entry_is_pinned(self) -> None:
        found = faults(self.lock)
        self.assertEqual(
            found,
            [],
            "package-lock.json has an entry that is not pinned to an exact version of the npm "
            "registry with a sha512 integrity:\n  " + "\n  ".join(found),
        )

    def test_a_removed_integrity_is_reported(self) -> None:
        for name in self.entries():
            with self.subTest(entry=name):
                lock, entry = self.planted(name)
                entry.pop("integrity", None)
                self.assertIn("absent", self.assert_reported(lock, name, "integrity"))

    def test_a_resolved_git_url_is_reported(self) -> None:
        for name in self.entries():
            with self.subTest(entry=name):
                lock, entry = self.planted(name)
                entry["resolved"] = "git+https://github.com/example/example.git#0123abc"
                self.assertIn("git+https://", self.assert_reported(lock, name, "resolved"))

    def test_a_resolved_http_url_is_reported(self) -> None:
        for name in self.entries():
            with self.subTest(entry=name):
                lock, entry = self.planted(name)
                self.assertTrue(str(entry.get("resolved")).startswith("https://"), entry.get("resolved"))
                entry["resolved"] = "http://" + entry["resolved"][len("https://"):]
                self.assertIn("http://registry.npmjs.org/", self.assert_reported(lock, name, "resolved"))

    def test_a_version_range_is_reported(self) -> None:
        for name in self.entries():
            with self.subTest(entry=name):
                lock, entry = self.planted(name)
                entry["version"] = "^" + str(entry.get("version"))
                self.assertIn('"^', self.assert_reported(lock, name, "version"))

    def test_a_link_is_reported(self) -> None:
        for name in self.entries():
            with self.subTest(entry=name):
                lock, entry = self.planted(name)
                entry["link"] = True
                self.assert_reported(lock, name, "link")

    def test_the_faults_were_planted_in_copies(self) -> None:
        lock, entry = self.planted(self.entries()[0])
        del entry["integrity"]
        entry["link"] = True
        self.assertEqual(len(faults(lock)), 2)
        # The document as read took no change, and neither did the file.
        self.assertEqual(self.lock, json.loads(self.text))
        self.assertEqual(LOCK.read_text(encoding="utf-8"), self.text)


if __name__ == "__main__":
    unittest.main()
