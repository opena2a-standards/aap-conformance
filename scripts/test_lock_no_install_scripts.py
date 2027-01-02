#!/usr/bin/env python3
"""Tests that package-lock.json has no install script and no stray package.

A person who runs the README's `npm install` gets every entry of the
`packages` object of package-lock.json. These tests hold that object to four
rules:

- no entry has `hasInstallScript`, the mark npm writes on a package that runs
  code of its own when it is installed;
- no entry has `link` (a folder of the machine) or `inBundle` (a package
  shipped inside another one's tarball);
- every entry besides the root is reached from the root entry by following
  dependencies, optionalDependencies and peerDependencies, and for the root
  entry devDependencies too, which `npm install` also installs;
- every name so followed resolves to an entry, unless it is an optional
  dependency or an optional peer dependency.

A name is resolved as npm does it: node_modules/<name> under the path of the
entry that asks for it, then under each parent path up to the root.

The marks are read as the lock file records them; no package is opened. That
each entry is pinned to a registry version and a hash is the subject of
test_package_lock_entries_pinned.py.

The tests read package.json and package-lock.json only, and plant their faults
in objects held in memory: they run neither node nor npm, use no network and
write nothing.

Usage:
    python3 scripts/test_lock_no_install_scripts.py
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
# The name of the root entry in the `packages` object.
ROOT = ""
MODULES = "node_modules"
GROUPS = ("dependencies", "optionalDependencies", "peerDependencies")
# npm installs the devDependencies of the root only.
ROOT_GROUPS = GROUPS + ("devDependencies",)


def packages_of(lock: dict) -> dict:
    """The `packages` object of the lock; an AssertionError if it has none."""
    packages = lock.get("packages")
    if not isinstance(packages, dict):
        raise AssertionError('package-lock.json has no "packages" object, so there is nothing to check')
    if ROOT not in packages:
        raise AssertionError('the "packages" object of package-lock.json has no root entry ""')
    return packages


def marked(packages: dict, member: str) -> list[str]:
    """One line for each entry, the root included, on which `member` is set."""
    return [f"{path or 'the root entry'}: {member} is set" for path, entry in packages.items() if entry.get(member)]


def asked_for(path: str, entry: dict) -> dict[str, bool]:
    """The names the entry at `path` depends on, each with whether it is required."""
    optional = entry.get("optionalDependencies", {})
    peers_meta = entry.get("peerDependenciesMeta", {})
    names: dict[str, bool] = {}
    for group in ROOT_GROUPS if path == ROOT else GROUPS:
        for name in entry.get(group, {}):
            # npm lets optionalDependencies override a name of another group.
            may_be_absent = name in optional or (
                group == "peerDependencies" and peers_meta.get(name, {}).get("optional") is True
            )
            names[name] = names.get(name, False) or not may_be_absent
    return names


def parent_of(path: str) -> str:
    """The path of the folder whose node_modules holds the entry at `path`."""
    parts = path.split("/")
    while parts and parts.pop() != MODULES:
        pass
    return "/".join(parts)


def resolve(packages: dict, path: str, name: str) -> str | None:
    """The path of the entry that `name` is for the entry at `path`, or None."""
    while True:
        candidate = f"{path}/{MODULES}/{name}" if path else f"{MODULES}/{name}"
        if candidate in packages:
            return candidate
        if path == ROOT:
            return None
        path = parent_of(path)


def unreached(packages: dict) -> list[str]:
    """One line for each entry that no chain of dependencies from the root reaches."""
    reached = {ROOT}
    waiting = [ROOT]
    while waiting:
        path = waiting.pop()
        for name in asked_for(path, packages[path]):
            found = resolve(packages, path, name)
            if found is not None and found not in reached:
                reached.add(found)
                waiting.append(found)
    return [f"{path}: no dependency reaches it from the root entry" for path in packages if path not in reached]


def unresolved(packages: dict) -> list[str]:
    """One line for each required dependency name that resolves to no entry."""
    return [
        f"{name}: {path or 'the root entry'} depends on it, and it resolves to no entry"
        for path, entry in packages.items()
        for name, required in asked_for(path, entry).items()
        if required and resolve(packages, path, name) is None
    ]


def faults(packages: dict) -> list[str]:
    """Every fault of every rule."""
    found = []
    for member in ("hasInstallScript", "link", "inBundle"):
        found.extend(marked(packages, member))
    return found + unreached(packages) + unresolved(packages)


# left has a right of its own; outer uses the right at the top. The two at the
# top depend on each other, which npm allows.
LOCK_SAMPLE = {
    "name": "sample",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "sample", "dependencies": {"@scope/left": "1.0.0", "outer": "1.0.0"}},
        "node_modules/@scope/left": {"version": "1.0.0", "dependencies": {"right": "^2.0.0"}},
        "node_modules/@scope/left/node_modules/right": {"version": "2.0.0", "dependencies": {"outer": "^1.0.0"}},
        "node_modules/outer": {"version": "1.0.0", "dependencies": {"right": "^1.0.0"}},
        "node_modules/right": {"version": "1.0.0", "peerDependencies": {"outer": "^1.0.0"}},
    },
}
LEFT = "node_modules/@scope/left"
NESTED = "node_modules/@scope/left/node_modules/right"
OUTER = "node_modules/outer"
RIGHT = "node_modules/right"


class PlantedFaultsTest(unittest.TestCase):
    """The checking functions, on lock objects made here."""

    def setUp(self) -> None:
        self.lock = copy.deepcopy(LOCK_SAMPLE)
        self.packages = packages_of(self.lock)

    def test_a_sound_lock(self) -> None:
        self.assertEqual(faults(self.packages), [])

    def test_an_install_script(self) -> None:
        for path in (LEFT, NESTED):
            with self.subTest(path=path):
                packages = copy.deepcopy(self.packages)
                packages[path]["hasInstallScript"] = True
                self.assertEqual(marked(packages, "hasInstallScript"), [f"{path}: hasInstallScript is set"])
                self.assertEqual(faults(packages), [f"{path}: hasInstallScript is set"])

    def test_an_install_script_of_the_root(self) -> None:
        self.packages[ROOT]["hasInstallScript"] = True
        self.assertEqual(faults(self.packages), ["the root entry: hasInstallScript is set"])

    def test_a_linked_entry(self) -> None:
        self.packages[RIGHT]["link"] = True
        self.assertEqual(marked(self.packages, "link"), [f"{RIGHT}: link is set"])
        self.assertEqual(faults(self.packages), [f"{RIGHT}: link is set"])

    def test_a_bundled_entry(self) -> None:
        self.packages[NESTED]["inBundle"] = True
        self.assertEqual(marked(self.packages, "inBundle"), [f"{NESTED}: inBundle is set"])
        self.assertEqual(faults(self.packages), [f"{NESTED}: inBundle is set"])

    def test_a_mark_that_is_false(self) -> None:
        for member in ("hasInstallScript", "link", "inBundle"):
            self.packages[RIGHT][member] = False
        self.assertEqual(faults(self.packages), [])

    def test_an_orphan_entry(self) -> None:
        for path in ("node_modules/orphan", "node_modules/@scope/orphan", f"{OUTER}/node_modules/orphan"):
            with self.subTest(path=path):
                packages = copy.deepcopy(self.packages)
                packages[path] = {"version": "1.0.0", "dependencies": {"right": "^1.0.0"}}
                self.assertEqual(unreached(packages), [f"{path}: no dependency reaches it from the root entry"])
                self.assertEqual(faults(packages), unreached(packages))

    def test_orphans_that_depend_on_each_other(self) -> None:
        self.packages["node_modules/a"] = {"version": "1.0.0", "dependencies": {"b": "1.0.0"}}
        self.packages["node_modules/b"] = {"version": "1.0.0", "dependencies": {"a": "1.0.0"}}
        found = unreached(self.packages)
        self.assertEqual([line.split(":")[0] for line in found], ["node_modules/a", "node_modules/b"])

    def test_an_entry_hidden_by_a_nested_one(self) -> None:
        # With outer asking for nothing, left finds its own right, not the top one.
        del self.packages[OUTER]["dependencies"]
        self.assertEqual(unreached(self.packages), [f"{RIGHT}: no dependency reaches it from the root entry"])

    def test_an_unresolved_dependency(self) -> None:
        for path, where in ((ROOT, "the root entry"), (NESTED, NESTED)):
            for group in ("dependencies", "peerDependencies"):
                with self.subTest(path=path, group=group):
                    packages = copy.deepcopy(self.packages)
                    packages[path].setdefault(group, {})["missing"] = "^1.0.0"
                    line = f"missing: {where} depends on it, and it resolves to no entry"
                    self.assertEqual(unresolved(packages), [line])
                    self.assertEqual(faults(packages), [line])

    def test_a_name_found_only_beside_the_entry_that_asks(self) -> None:
        # The right inside left is out of outer's sight.
        del self.packages[RIGHT]
        self.assertEqual(
            unresolved(self.packages), [f"right: {OUTER} depends on it, and it resolves to no entry"]
        )

    def test_optional_names_may_be_absent(self) -> None:
        self.packages[LEFT]["optionalDependencies"] = {"missing": "^1.0.0"}
        self.packages[OUTER]["peerDependencies"] = {"missing": "^1.0.0"}
        self.packages[OUTER]["peerDependenciesMeta"] = {"missing": {"optional": True}}
        self.assertEqual(faults(self.packages), [])
        # A peer marked as not optional is required, and so is a dependency.
        self.packages[OUTER]["peerDependenciesMeta"]["missing"]["optional"] = False
        line = f"missing: {OUTER} depends on it, and it resolves to no entry"
        self.assertEqual(faults(self.packages), [line])
        self.packages[OUTER]["peerDependenciesMeta"]["missing"]["optional"] = True
        self.packages[OUTER]["dependencies"]["missing"] = "^1.0.0"
        self.assertEqual(faults(self.packages), [line])

    def test_every_followed_group_reaches(self) -> None:
        self.packages["node_modules/extra"] = {"version": "1.0.0"}
        for path, groups in ((ROOT, ROOT_GROUPS), (RIGHT, GROUPS)):
            for group in groups:
                with self.subTest(path=path, group=group):
                    packages = copy.deepcopy(self.packages)
                    packages[path].setdefault(group, {})["extra"] = "^1.0.0"
                    self.assertEqual(faults(packages), [])

    def test_dev_dependencies_of_a_package_are_not_followed(self) -> None:
        self.packages["node_modules/extra"] = {"version": "1.0.0"}
        self.packages[RIGHT]["devDependencies"] = {"extra": "^1.0.0", "missing": "^1.0.0"}
        self.assertEqual(
            faults(self.packages), ["node_modules/extra: no dependency reaches it from the root entry"]
        )

    def test_a_lock_without_a_packages_object(self) -> None:
        for lock in ({"lockfileVersion": 1, "dependencies": {}}, {"packages": []}, {"packages": None}):
            with self.subTest(lock=lock):
                with self.assertRaisesRegex(AssertionError, 'no "packages" object'):
                    packages_of(lock)

    def test_a_lock_without_a_root_entry(self) -> None:
        for packages in ({}, {RIGHT: {"version": "1.0.0"}}):
            with self.subTest(packages=packages):
                with self.assertRaisesRegex(AssertionError, "no root entry"):
                    packages_of({"packages": packages})


class LockNoInstallScriptsTest(unittest.TestCase):
    """package-lock.json of the repository."""

    def setUp(self) -> None:
        self.packages = packages_of(json.loads(LOCK.read_text(encoding="utf-8")))

    def assert_none(self, found: list[str], message: str) -> None:
        self.assertEqual(found, [], f"{message}:\n  " + "\n  ".join(found))

    def test_no_entry_has_an_install_script(self) -> None:
        self.assert_none(
            marked(self.packages, "hasInstallScript"),
            "package-lock.json has an entry that runs code when it is installed",
        )

    def test_no_entry_is_linked_or_bundled(self) -> None:
        self.assert_none(
            marked(self.packages, "link") + marked(self.packages, "inBundle"),
            "package-lock.json has an entry that is a link or comes inside another package",
        )

    def test_every_entry_is_reached(self) -> None:
        self.assert_none(unreached(self.packages), "package-lock.json has an entry that nothing asks for")

    def test_every_dependency_resolves(self) -> None:
        self.assert_none(unresolved(self.packages), "package-lock.json lacks an entry for a dependency")

    def test_package_json_reaches_the_same_entries(self) -> None:
        # package.json in the place of the root entry, which npm copies from it.
        packages = {**self.packages, ROOT: json.loads(PACKAGE.read_text(encoding="utf-8"))}
        self.assert_none(
            unreached(packages) + unresolved(packages),
            "package-lock.json does not hold exactly what package.json asks for",
        )


if __name__ == "__main__":
    unittest.main()
