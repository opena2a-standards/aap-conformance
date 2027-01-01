#!/usr/bin/env python3
"""Tests that package-lock.json's root entry agrees with package.json.

package-lock.json repeats package.json's own members twice: `name` and
`version` at its top level, and those two with `license`, `engines` and the
dependency maps in its root entry, the entry of `packages` whose name is the
empty string. npm rewrites the lock file when the two files differ, so a
person who follows the README's `npm install` in a clean checkout would be
left with a modified package-lock.json. package.json is the source of truth:
a difference is mended in the lock file, with `npm install
--package-lock-only` or by hand in the root entry.

A member is compared as it is written: one that is present in one file and
absent from the other is a difference, and so is one whose value differs. The
order of the members of an object is not compared. A lock file with no
`packages` map (the format npm wrote before version 7) has no root entry to
compare and is reported as such, not converted.

The tests read the two files only: they run neither node nor npm and use no
network.

Usage:
    python3 scripts/test_package_lock_root_entry.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE = REPO_ROOT / "package.json"
LOCK = REPO_ROOT / "package-lock.json"
# The members the lock's root entry repeats from package.json.
ROOT_MEMBERS = (
    "name",
    "version",
    "license",
    "engines",
    "dependencies",
    "devDependencies",
    "optionalDependencies",
)
# The members the lock file repeats at its top level.
TOP_MEMBERS = ("name", "version")
ABSENT = object()


def written(value: object) -> str:
    """`value` as it reads in a message: its JSON text, or "absent"."""
    return "absent" if value is ABSENT else json.dumps(value, sort_keys=True)


def member_difference(member: str, package: dict, other: dict, where: str) -> str | None:
    """How `member` of `other` (the place `where`) differs from package.json's, or None."""
    ours = package.get(member, ABSENT)
    theirs = other.get(member, ABSENT)
    if ours is ABSENT and theirs is ABSENT:
        return None
    if ours is not ABSENT and theirs is not ABSENT and type(ours) is type(theirs) and ours == theirs:
        return None
    return f"{member}: package.json has {written(ours)}, {where} has {written(theirs)}"


def differences(package: object, lock: object) -> list[str]:
    """Every way the lock document is out of step with the package document.

    Each line starts with the name of the member it is about. An empty list
    says the two agree.
    """
    if not isinstance(package, dict):
        return ["package.json is not a JSON object"]
    if not isinstance(lock, dict):
        return ["package-lock.json is not a JSON object"]
    found = []
    for member in TOP_MEMBERS:
        difference = member_difference(member, package, lock, "the top level of package-lock.json")
        if difference:
            found.append(difference)
    packages = lock.get("packages", ABSENT)
    if not isinstance(packages, dict):
        found.append(
            'packages: package-lock.json has no "packages" map (an older lock format), '
            "so it has no root entry to compare"
        )
        return found
    root = packages.get("", ABSENT)
    if not isinstance(root, dict):
        found.append('packages[""]: package-lock.json has no root entry')
        return found
    for member in ROOT_MEMBERS:
        difference = member_difference(member, package, root, 'packages[""] of package-lock.json')
        if difference:
            found.append(difference)
    return found


def members_named(found: list[str]) -> list[str]:
    """The member each line of `found` is about, in order."""
    return [line.split(":", 1)[0] for line in found]


PACKAGE_SAMPLE = {
    "name": "sample",
    "version": "1.2.3",
    "private": True,
    "description": "Not repeated in the lock file.",
    "license": "Apache-2.0",
    "dependencies": {"left": "1.0.0", "right": "2.0.0"},
    "devDependencies": {"tool": "3.0.0"},
    "optionalDependencies": {"extra": "4.0.0"},
    "engines": {"node": ">=22"},
}
LOCK_SAMPLE = {
    "name": "sample",
    "version": "1.2.3",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {
            "name": "sample",
            "version": "1.2.3",
            "license": "Apache-2.0",
            "dependencies": {"right": "2.0.0", "left": "1.0.0"},
            "devDependencies": {"tool": "3.0.0"},
            "optionalDependencies": {"extra": "4.0.0"},
            "engines": {"node": ">=22"},
        },
        "node_modules/left": {"version": "1.0.0", "license": "MIT", "engines": {"node": ">=4"}},
    },
}


class DifferencesTest(unittest.TestCase):
    """The comparison, on documents made here."""

    def setUp(self) -> None:
        self.package = copy.deepcopy(PACKAGE_SAMPLE)
        self.lock = copy.deepcopy(LOCK_SAMPLE)
        self.root = self.lock["packages"][""]

    def named(self) -> list[str]:
        return members_named(differences(self.package, self.lock))

    def test_documents_that_agree(self) -> None:
        self.assertEqual(differences(self.package, self.lock), [])

    def test_the_order_of_members_is_not_compared(self) -> None:
        self.root["dependencies"] = {"left": "1.0.0", "right": "2.0.0"}
        self.package["dependencies"] = {"right": "2.0.0", "left": "1.0.0"}
        self.assertEqual(differences(self.package, self.lock), [])

    def test_members_absent_from_both_agree(self) -> None:
        for member in ("version", "license", "engines", "devDependencies", "optionalDependencies"):
            del self.package[member]
            del self.root[member]
        del self.lock["version"]
        self.assertEqual(differences(self.package, self.lock), [])

    def test_each_root_member_changed_in_the_lock(self) -> None:
        changed = {
            "name": "other",
            "version": "1.2.4",
            "license": "MIT",
            "engines": {"node": ">=20"},
            "dependencies": {"left": "1.0.1", "right": "2.0.0"},
            "devDependencies": {"tool": "3.0.1"},
            "optionalDependencies": {"extra": "4.0.1"},
        }
        self.assertEqual(sorted(changed), sorted(ROOT_MEMBERS))
        for member, value in changed.items():
            with self.subTest(member=member):
                lock = copy.deepcopy(self.lock)
                lock["packages"][""][member] = value
                self.assertEqual(members_named(differences(self.package, lock)), [member])

    def test_each_root_member_absent_from_the_lock(self) -> None:
        for member in ROOT_MEMBERS:
            with self.subTest(member=member):
                lock = copy.deepcopy(self.lock)
                del lock["packages"][""][member]
                found = differences(self.package, lock)
                self.assertEqual(members_named(found), [member])
                self.assertIn("absent", found[0])

    def test_each_root_member_absent_from_the_package(self) -> None:
        for member in ROOT_MEMBERS:
            if member in TOP_MEMBERS:
                continue  # the top level of the lock repeats these: see the test below
            with self.subTest(member=member):
                package = copy.deepcopy(self.package)
                del package[member]
                found = differences(package, self.lock)
                self.assertEqual(members_named(found), [member])
                self.assertIn("package.json has absent", found[0])

    def test_a_name_or_version_absent_from_the_package_is_reported_in_both_places(self) -> None:
        for member in TOP_MEMBERS:
            with self.subTest(member=member):
                package = copy.deepcopy(self.package)
                del package[member]
                found = differences(package, self.lock)
                self.assertEqual(members_named(found), [member, member])
                self.assertIn("the top level", found[0])
                self.assertIn('packages[""]', found[1])

    def test_a_top_level_name_or_version_that_differs(self) -> None:
        for member, value in (("name", "other"), ("version", "9.9.9")):
            with self.subTest(member=member, how="changed"):
                lock = copy.deepcopy(self.lock)
                lock[member] = value
                found = differences(self.package, lock)
                self.assertEqual(members_named(found), [member])
                self.assertIn("the top level", found[0])
            with self.subTest(member=member, how="absent"):
                lock = copy.deepcopy(self.lock)
                del lock[member]
                self.assertEqual(members_named(differences(self.package, lock)), [member])

    def test_a_dependency_added_to_one_side(self) -> None:
        self.root["dependencies"]["third"] = "5.0.0"
        self.assertEqual(self.named(), ["dependencies"])

    def test_an_empty_map_is_not_an_absent_one(self) -> None:
        del self.root["devDependencies"]
        self.package["devDependencies"] = {}
        self.assertEqual(self.named(), ["devDependencies"])

    def test_a_value_of_another_type_differs(self) -> None:
        self.root["version"] = 1
        self.package["version"] = True
        self.lock["version"] = True
        self.assertEqual(self.named(), ["version"])

    def test_the_message_gives_both_values(self) -> None:
        self.root["engines"] = {"node": ">=20"}
        self.assertEqual(
            differences(self.package, self.lock),
            ['engines: package.json has {"node": ">=22"}, packages[""] of package-lock.json has {"node": ">=20"}'],
        )

    def test_members_the_lock_does_not_repeat_are_not_compared(self) -> None:
        self.package["description"] = "Changed."
        self.package["private"] = False
        self.package["scripts"] = {"test": "true"}
        self.assertEqual(differences(self.package, self.lock), [])

    def test_other_entries_of_the_lock_are_not_compared(self) -> None:
        self.lock["packages"]["node_modules/left"]["engines"] = {"node": ">=99"}
        self.lock["packages"]["node_modules/left"]["version"] = "9.9.9"
        self.assertEqual(differences(self.package, self.lock), [])

    def test_a_lock_without_a_packages_map(self) -> None:
        old = {"name": "sample", "version": "1.2.3", "lockfileVersion": 1, "dependencies": {}}
        found = differences(self.package, old)
        self.assertEqual(members_named(found), ["packages"])
        self.assertIn("older lock format", found[0])
        self.lock["packages"] = []
        self.assertEqual(self.named(), ["packages"])

    def test_a_lock_without_a_root_entry(self) -> None:
        del self.lock["packages"][""]
        self.assertEqual(self.named(), ['packages[""]'])
        self.lock["packages"][""] = "sample"
        self.assertEqual(self.named(), ['packages[""]'])

    def test_a_document_that_is_not_an_object(self) -> None:
        self.assertEqual(differences([], self.lock), ["package.json is not a JSON object"])
        self.assertEqual(differences(self.package, []), ["package-lock.json is not a JSON object"])


class PackageLockRootEntryTest(unittest.TestCase):
    """The two files of the repository."""

    def setUp(self) -> None:
        self.package = json.loads(PACKAGE.read_text(encoding="utf-8"))
        self.lock = json.loads(LOCK.read_text(encoding="utf-8"))

    def test_the_lock_has_a_root_entry(self) -> None:
        packages = self.lock.get("packages")
        self.assertIsInstance(
            packages, dict, 'package-lock.json has no "packages" map (an older lock format)'
        )
        self.assertIsInstance(packages.get(""), dict, 'package-lock.json has no root entry (packages[""])')

    def test_the_lock_agrees_with_the_package(self) -> None:
        found = differences(self.package, self.lock)
        self.assertEqual(
            found,
            [],
            "package-lock.json is out of step with package.json, which is the source of truth "
            "(mend the lock file with `npm install --package-lock-only`):\n  " + "\n  ".join(found),
        )

    def test_the_comparison_is_not_empty(self) -> None:
        # The members below are the ones the two proofs that follow change.
        self.assertIsInstance(self.package.get("engines"), dict, "package.json has no engines object")
        self.assertTrue(self.package["engines"], "package.json engines is empty")
        self.assertIsInstance(self.package.get("dependencies"), dict, "package.json has no dependencies")
        self.assertTrue(self.package["dependencies"], "package.json dependencies is empty")

    def test_a_changed_engines_value_is_reported(self) -> None:
        for side in ("package.json", "package-lock.json"):
            with self.subTest(changed_in=side):
                package = copy.deepcopy(self.package)
                lock = copy.deepcopy(self.lock)
                engines = package["engines"] if side == "package.json" else lock["packages"][""]["engines"]
                engine = sorted(engines)[0]
                engines[engine] = engines[engine] + " <1"
                found = differences(package, lock)
                self.assertEqual(members_named(found), ["engines"], found)
                self.assertIn(" <1", found[0])

    def test_a_removed_dependency_is_reported(self) -> None:
        for side in ("package.json", "package-lock.json"):
            with self.subTest(removed_from=side):
                package = copy.deepcopy(self.package)
                lock = copy.deepcopy(self.lock)
                dependencies = (
                    package["dependencies"] if side == "package.json" else lock["packages"][""]["dependencies"]
                )
                removed = sorted(dependencies)[0]
                del dependencies[removed]
                found = differences(package, lock)
                self.assertEqual(members_named(found), ["dependencies"], found)
                self.assertIn(removed, found[0])

    def test_two_faults_are_both_reported(self) -> None:
        package = copy.deepcopy(self.package)
        lock = copy.deepcopy(self.lock)
        lock["packages"][""]["engines"] = {"node": "0"}
        del package["dependencies"]
        self.assertEqual(sorted(members_named(differences(package, lock))), ["dependencies", "engines"])
        # The copies took the changes: the documents as read still agree.
        self.assertEqual(differences(self.package, self.lock), [])


if __name__ == "__main__":
    unittest.main()
