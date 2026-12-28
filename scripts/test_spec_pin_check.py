#!/usr/bin/env python3
"""Tests that scripts/spec_pin_check.py passes on the committed tree and exits nonzero once a pin it checks is broken.

The repository's check runs the two verifiers, scripts/schema_validation.py and
every scripts/test_*.py. scripts/spec_pin_check.py is run by CI alone, against a
checkout of the agent-authorization-protocol repository at the pinned ref, so
without this file a change that broke the script, or made it pass whatever it
read, would leave the check green.

What the script compares, given the path of a spec checkout as its one
argument, is this suite's reused bytes against the spec repository's:

  - the `token` of the compact fixtures it lists, against
    examples/tokens/*.jwt;
  - the `tokenGeneral` of the two general-form ACCEPT fixtures, against
    examples/tokens/cgt-v1.general.json and cgt-v1.hybrid.general.json;
  - the payload and the one remaining signature of cgt-hybrid-missing-mldsa65,
    against cgt-v1.hybrid.general.json without its ML-DSA-65 entry;
  - the `delegation.delegatorToken` of the DA fixtures it lists, against
    examples/tokens/cgt-v1.jwt or cgt-v1.fgc.jwt;
  - the six schemas under schemas/vendor/agent-authorization-protocol/,
    against schemas/*.schema.json;
  - vectors/test-keys.json, against examples/tokens/test-keys.json.

It prints one `PIN OK` or `DRIFT` line per comparison, then `SPEC PIN: PASS`
and exits 0, or `SPEC PIN: FAIL (<n> drifted)` and exits 1. Without exactly one
argument it prints its usage and exits 2.

The spec checkout is the one input that lies outside this repository: CI
fetches it from GitHub. These tests do not reach the network. They replace
that checkout with a local stand-in, a temporary folder laid out as the script
reads it (examples/tokens/ and schemas/) and filled from the committed tree:
each published token file from the one fixture that carries that token
unchanged (ait-v1.jwt from ait-compact-valid, and so on, see TOKEN_SOURCES and
GENERAL_SOURCES), the schemas from the vendored copies, test-keys.json from
vectors/. So the passing case shows that the script runs to its end over the
committed tree and that the committed tree agrees with itself wherever the
script compares two things (every fixture that reuses cgt-v1.jwt carries the
same bytes, for one); that those bytes are the pinned spec ref's is what CI's
own run against the real checkout shows, and no test here can.

The script finds the suite's side beside itself (its root is the parent of the
folder it is in). The first test runs the committed script where it is, which
only reads; every other test copies the script, fixtures/*.json, the vendored
schemas and vectors/test-keys.json into a temporary folder and runs the copy
there, so that either side of a pin can be changed. The working tree is only
read. The tests check that:

  - over the committed tree, and over the untouched copy, the script exits 0
    with no DRIFT line and a comparison of every kind above;
  - after one pinned value is changed, on the suite's side or on the spec's,
    one case per kind of pin, the script exits 1, prints a DRIFT line that
    names each comparison the change breaks and none for any other, and counts
    them in its FAIL line;
  - with no argument, or two, it exits 2 with its usage and compares nothing;
  - with a spec path that does not exist, a file it reads missing on either
    side, or a published token that is not JSON where JSON is read, it exits
    nonzero and prints no `SPEC PIN: PASS`. The script reports such an input
    with a Python traceback today; the tests hold the exit status and, for a
    missing file, that its name is in the output, not the form of the report.

Usage:
    python3 scripts/test_spec_pin_check.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "spec_pin_check.py"
FIXTURES = REPO_ROOT / "fixtures"
VENDORED = REPO_ROOT / "schemas" / "vendor" / "agent-authorization-protocol"
VENDORED_LABEL = "schemas/vendor/agent-authorization-protocol"
TEST_KEYS = REPO_ROOT / "vectors" / "test-keys.json"

# The stand-in for the spec checkout: each published compact token, taken from
# the `token` of the fixture that is that token unchanged.
TOKEN_SOURCES = {
    "ait-v1.jwt": "ait-compact-valid",
    "cgt-v1.jwt": "cgt-compact-valid",
    "da-v1.jwt": "da-compact-valid",
    "bac-v1.jwt": "bac-compact-valid",
    "cgt-v1.mldsa65.jwt": "cgt-mldsa65-compact-valid",
    "cgt-v1.fgc.jwt": "cgt-compact-fgc-valid",
    "da-v1.fgc.jwt": "da-compact-fgc-valid",
    "bac-v1.session.jwt": "bac-compact-session-valid",
}
# And each published general-form token, from the `tokenGeneral` of its fixture.
GENERAL_SOURCES = {
    "cgt-v1.general.json": "cgt-general-valid",
    "cgt-v1.hybrid.general.json": "cgt-hybrid-general-valid",
}

STRIPPED_HYBRID = "cgt-hybrid-missing-mldsa65"
STRIPPED_HYBRID_LABEL = f"{STRIPPED_HYBRID} == cgt-v1.hybrid.general.json minus its ML-DSA-65 entry"
TEST_KEYS_LABEL = "vectors/test-keys.json == examples/tokens/test-keys.json"

PIN_LINE = re.compile(r"^(PIN OK |DRIFT  ) (.+)$")
PASS_LINE = "SPEC PIN: PASS"
FAIL_LINE = re.compile(r"^SPEC PIN: FAIL \((\d+) drifted\)$")
USAGE = "usage: spec_pin_check.py"
TRACEBACK = "Traceback (most recent call last)"


def altered(text: str) -> str:
    """`text` with its last character replaced by another one of the base64url alphabet."""
    return text[:-1] + ("A" if text[-1] != "A" else "B")


def tree_digest() -> str:
    """A digest of every file the tests read or copy, to show the working tree is left as it was."""
    digest = hashlib.sha256()
    paths = [SCRIPT, TEST_KEYS, *sorted(FIXTURES.glob("*.json")), *sorted(VENDORED.glob("*"))]
    for path in paths:
        digest.update(str(path.relative_to(REPO_ROOT)).encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def report(proc: subprocess.CompletedProcess[str]) -> str:
    return f"exit {proc.returncode}\nstdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-2000:]}"


def output(proc: subprocess.CompletedProcess[str]) -> str:
    return proc.stdout + "\n" + proc.stderr


def pin_lines(proc: subprocess.CompletedProcess[str]) -> list[tuple[bool, str]]:
    """(held, label) of each comparison line `proc` printed, in order."""
    matches = (PIN_LINE.match(line) for line in proc.stdout.splitlines())
    return [(match.group(1) == "PIN OK ", match.group(2)) for match in matches if match]


def drifted(proc: subprocess.CompletedProcess[str]) -> list[str]:
    return sorted(label for held, label in pin_lines(proc) if not held)


class SpecPinCheckTest(unittest.TestCase):
    """python3 scripts/spec_pin_check.py <spec checkout>, with a local stand-in for the checkout."""

    def setUp(self) -> None:
        self.assertTrue(SCRIPT.is_file(), f"{SCRIPT} is missing")
        self.fixture_names = sorted(path.name for path in FIXTURES.glob("*.json"))
        self.assertTrue(self.fixture_names, f"no fixtures under {FIXTURES}")
        self.schema_names = sorted(path.name for path in VENDORED.glob("*.schema.json"))
        self.assertTrue(self.schema_names, f"no schemas under {VENDORED}")
        self.digest_before = tree_digest()

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.assertNotIn(REPO_ROOT, [self.tmp, *self.tmp.parents], "the temporary folder is inside the working tree")

        # The suite's side: a copy of the script and of what it reads beside itself.
        self.root = self.tmp / "suite"
        (self.root / "scripts").mkdir(parents=True)
        self.script = self.root / "scripts" / SCRIPT.name
        shutil.copyfile(SCRIPT, self.script)
        (self.root / "fixtures").mkdir()
        for name in self.fixture_names:
            shutil.copyfile(FIXTURES / name, self.root / "fixtures" / name)
        self.vendored = self.root / "schemas" / "vendor" / VENDORED.name
        shutil.copytree(VENDORED, self.vendored)
        (self.root / "vectors").mkdir()
        shutil.copyfile(TEST_KEYS, self.root / "vectors" / TEST_KEYS.name)

        # The spec's side: the stand-in for the checkout CI fetches.
        self.spec = self.tmp / "spec"
        self.tokens = self.spec / "examples" / "tokens"
        self.tokens.mkdir(parents=True)
        for token_file, fixture_name in TOKEN_SOURCES.items():
            token = self.committed(fixture_name)["token"]
            (self.tokens / token_file).write_text(token + "\n", encoding="utf-8")
        for token_file, fixture_name in GENERAL_SOURCES.items():
            general = self.committed(fixture_name)["tokenGeneral"]
            (self.tokens / token_file).write_text(json.dumps(general, indent=2) + "\n", encoding="utf-8")
        shutil.copyfile(TEST_KEYS, self.tokens / TEST_KEYS.name)
        (self.spec / "schemas").mkdir()
        for name in self.schema_names:
            shutil.copyfile(VENDORED / name, self.spec / "schemas" / name)

    def tearDown(self) -> None:
        self.assertEqual(tree_digest(), self.digest_before, "a test changed a file of the working tree")

    # -- running the script ------------------------------------------------

    def run_script(self, *args: str, script: Path | None = None) -> subprocess.CompletedProcess[str]:
        """Run the copy of the script (or `script`) with `args`, by default the stand-in spec checkout."""
        script = script or self.script
        return subprocess.run(
            [sys.executable, str(script), *(args or (str(self.spec),))],
            cwd=self.tmp,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=300,
        )

    # -- reading and changing the two sides --------------------------------

    def committed(self, fixture_name: str) -> dict:
        path = FIXTURES / f"{fixture_name}.json"
        self.assertTrue(path.is_file(), f"fixtures/{path.name} is not a committed fixture")
        return json.loads(path.read_text(encoding="utf-8"))

    def load_copy(self, fixture_name: str) -> dict:
        self.assertIn(f"{fixture_name}.json", self.fixture_names, f"{fixture_name} is not a committed fixture")
        return json.loads((self.root / "fixtures" / f"{fixture_name}.json").read_text(encoding="utf-8"))

    def write_copy(self, fixture_name: str, fixture: dict) -> None:
        path = self.root / "fixtures" / f"{fixture_name}.json"
        path.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")

    def load_spec_general(self, token_file: str) -> dict:
        return json.loads((self.tokens / token_file).read_text(encoding="utf-8"))

    def write_spec_general(self, token_file: str, general: dict) -> None:
        (self.tokens / token_file).write_text(json.dumps(general, indent=2) + "\n", encoding="utf-8")

    def alter_spec_token(self, token_file: str) -> None:
        path = self.tokens / token_file
        token = path.read_text(encoding="utf-8").strip()
        path.write_text(altered(token) + "\n", encoding="utf-8")

    # -- assertions --------------------------------------------------------

    def assert_passes(self, proc: subprocess.CompletedProcess[str]) -> list[str]:
        """`proc` exited 0 with every comparison held; returns the labels it compared."""
        self.assertEqual(proc.returncode, 0, report(proc))
        self.assertNotIn(TRACEBACK, output(proc), report(proc))
        self.assertEqual(drifted(proc), [], report(proc))
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertTrue(lines and lines[-1].startswith(PASS_LINE), report(proc))
        self.assertFalse(any(FAIL_LINE.match(line) for line in lines), report(proc))
        labels = [label for _, label in pin_lines(proc)]
        self.assertEqual(len(labels), len(set(labels)), f"a comparison is printed twice\n{report(proc)}")
        return labels

    def assert_compares_every_kind(self, labels: list[str], proc: subprocess.CompletedProcess[str]) -> None:
        """`labels` hold a comparison of every kind of pin, and one for every file of the stand-in."""
        for token_file, fixture_name in {**TOKEN_SOURCES, **GENERAL_SOURCES}.items():
            self.assertIn(f"{fixture_name} == {token_file}", labels, report(proc))
        self.assertIn(STRIPPED_HYBRID_LABEL, labels, report(proc))
        delegator = [label for label in labels if ".delegation.delegatorToken == " in label]
        self.assertTrue(delegator, f"no delegatorToken comparison\n{report(proc)}")
        for name in self.schema_names:
            self.assertIn(f"{VENDORED_LABEL}/{name} == schemas/{name}", labels, report(proc))
        self.assertIn(TEST_KEYS_LABEL, labels, report(proc))

    def baseline(self) -> list[str]:
        """The labels the script compares over the untouched copy, where all of them hold."""
        proc = self.run_script()
        return self.assert_passes(proc)

    def assert_drift(self, expected: list[str], compared: list[str]) -> None:
        """The script exits 1 over the copy and reports exactly the comparisons `expected` as drifted.

        `compared` is what the untouched copy compared: the same comparisons must
        still be printed, all but `expected` as held.
        """
        self.assertTrue(expected, "the test names no comparison to break")
        for label in expected:
            self.assertIn(label, compared, f"the script does not compare {label!r}")
        proc = self.run_script()
        self.assertNotEqual(proc.returncode, 0, f"the script exits 0 on a broken pin: {expected}\n{report(proc)}")
        # 1 is the script reporting drift; a traceback or a signal is a crash.
        self.assertEqual(proc.returncode, 1, report(proc))
        self.assertNotIn(TRACEBACK, output(proc), report(proc))
        self.assertEqual(drifted(proc), sorted(expected), report(proc))
        self.assertEqual([label for _, label in pin_lines(proc)], compared, report(proc))
        self.assertNotIn(PASS_LINE, output(proc), report(proc))
        counts = [int(m.group(1)) for m in map(FAIL_LINE.match, proc.stdout.splitlines()) if m]
        self.assertEqual(counts, [len(expected)], report(proc))

    def assert_fails_without_passing(self, proc: subprocess.CompletedProcess[str], named: str | None = None) -> None:
        """`proc` exited nonzero of its own accord, did not print PASS, and names `named` if given."""
        self.assertNotEqual(proc.returncode, 0, f"the script exits 0 on an input it cannot read\n{report(proc)}")
        self.assertGreater(proc.returncode, 0, report(proc))
        self.assertNotIn(PASS_LINE, output(proc), report(proc))
        if named is not None:
            self.assertIn(named, output(proc), f"the output does not name {named}\n{report(proc)}")

    # -- 1. the committed tree ---------------------------------------------

    def test_committed_tree_passes(self) -> None:
        # The committed script where it is, reading the committed fixtures,
        # vendored schemas and test keys; only the spec checkout is the stand-in.
        proc = self.run_script(str(self.spec), script=SCRIPT)
        labels = self.assert_passes(proc)
        self.assert_compares_every_kind(labels, proc)

    def test_untouched_copy_passes_with_the_same_comparisons(self) -> None:
        in_place = self.assert_passes(self.run_script(str(self.spec), script=SCRIPT))
        self.assertEqual(self.baseline(), in_place)

    def test_trailing_newline_of_a_published_token_is_not_drift(self) -> None:
        # The spec repository's .jwt files end in a newline; the fixtures' tokens do not.
        for token_file in TOKEN_SOURCES:
            text = (self.tokens / token_file).read_text(encoding="utf-8")
            self.assertTrue(text.endswith("\n") and not text[:-1].endswith("\n"), token_file)
        self.baseline()

    # -- 2. a broken pin, one case per kind --------------------------------

    def test_changed_compact_token_of_a_fixture_is_drift(self) -> None:
        compared = self.baseline()
        fixture = self.load_copy("ait-compact-valid")
        fixture["token"] = altered(fixture["token"])
        self.write_copy("ait-compact-valid", fixture)
        self.assert_drift(["ait-compact-valid == ait-v1.jwt"], compared)

    def test_changed_token_of_a_fixture_that_reuses_a_published_token_is_drift(self) -> None:
        # A REJECT fixture whose token must stay cgt-v1.jwt byte for byte.
        compared = self.baseline()
        fixture = self.load_copy("cgt-compact-expired")
        self.assertEqual(fixture["token"], self.committed("cgt-compact-valid")["token"])
        fixture["token"] = altered(fixture["token"])
        self.write_copy("cgt-compact-expired", fixture)
        self.assert_drift(["cgt-compact-expired == cgt-v1.jwt"], compared)

    def test_each_published_compact_token_changed_in_the_spec_is_drift(self) -> None:
        compared = self.baseline()
        for token_file, fixture_name in TOKEN_SOURCES.items():
            with self.subTest(token=token_file):
                path = self.tokens / token_file
                published = path.read_bytes()
                self.alter_spec_token(token_file)
                # Every fixture that reuses the token drifts, as a token or as a
                # delegator token, and nothing else does.
                expected = [label for label in compared if label.endswith(f" == {token_file}")]
                self.assertIn(f"{fixture_name} == {token_file}", expected)
                self.assert_drift(expected, compared)
                path.write_bytes(published)

    def test_published_token_reused_by_several_fixtures_drifts_in_each(self) -> None:
        compared = self.baseline()
        self.alter_spec_token("cgt-v1.jwt")
        expected = [label for label in compared if label.endswith(" == cgt-v1.jwt")]
        for label in (
            "cgt-compact-valid == cgt-v1.jwt",
            "cgt-compact-expired == cgt-v1.jwt",
            "da-compact-valid.delegation.delegatorToken == cgt-v1.jwt",
        ):
            self.assertIn(label, expected)
        self.assert_drift(expected, compared)

    def test_changed_general_form_token_of_a_fixture_is_drift(self) -> None:
        compared = self.baseline()
        fixture = self.load_copy("cgt-general-valid")
        general = fixture["tokenGeneral"]
        fixture["tokenGeneral"] = {**general, "payload": altered(general["payload"])}
        self.write_copy("cgt-general-valid", fixture)
        self.assert_drift(["cgt-general-valid == cgt-v1.general.json"], compared)

    def test_changed_signature_of_a_published_general_form_token_is_drift(self) -> None:
        compared = self.baseline()
        general = self.load_spec_general("cgt-v1.general.json")
        first = general["signatures"][0]
        general["signatures"][0] = {**first, "signature": altered(first["signature"])}
        self.write_spec_general("cgt-v1.general.json", general)
        self.assert_drift(["cgt-general-valid == cgt-v1.general.json"], compared)

    def test_changed_payload_of_the_published_hybrid_drifts_in_both_fixtures_that_reuse_it(self) -> None:
        compared = self.baseline()
        hybrid = self.load_spec_general("cgt-v1.hybrid.general.json")
        hybrid["payload"] = altered(hybrid["payload"])
        self.write_spec_general("cgt-v1.hybrid.general.json", hybrid)
        self.assert_drift(
            ["cgt-hybrid-general-valid == cgt-v1.hybrid.general.json", STRIPPED_HYBRID_LABEL], compared
        )

    def test_changed_mldsa65_entry_of_the_published_hybrid_drifts_only_where_it_is_carried(self) -> None:
        # The stripped fixture carries the payload and the first (Ed25519) entry
        # alone, so the second entry is no pin of it.
        compared = self.baseline()
        hybrid = self.load_spec_general("cgt-v1.hybrid.general.json")
        self.assertEqual(len(hybrid["signatures"]), 2)
        second = hybrid["signatures"][1]
        hybrid["signatures"][1] = {**second, "signature": altered(second["signature"])}
        self.write_spec_general("cgt-v1.hybrid.general.json", hybrid)
        self.assert_drift(["cgt-hybrid-general-valid == cgt-v1.hybrid.general.json"], compared)

    def test_changed_payload_of_the_stripped_hybrid_fixture_is_drift(self) -> None:
        compared = self.baseline()
        fixture = self.load_copy(STRIPPED_HYBRID)
        general = fixture["tokenGeneral"]
        fixture["tokenGeneral"] = {**general, "payload": altered(general["payload"])}
        self.write_copy(STRIPPED_HYBRID, fixture)
        self.assert_drift([STRIPPED_HYBRID_LABEL], compared)

    def test_changed_signature_entry_of_the_stripped_hybrid_fixture_is_drift(self) -> None:
        compared = self.baseline()
        fixture = self.load_copy(STRIPPED_HYBRID)
        general = fixture["tokenGeneral"]
        self.assertEqual(len(general["signatures"]), 1)
        entry = general["signatures"][0]
        fixture["tokenGeneral"] = {**general, "signatures": [{**entry, "signature": altered(entry["signature"])}]}
        self.write_copy(STRIPPED_HYBRID, fixture)
        self.assert_drift([STRIPPED_HYBRID_LABEL], compared)

    def test_stripped_hybrid_fixture_that_keeps_the_mldsa65_entry_is_drift(self) -> None:
        compared = self.baseline()
        fixture = self.load_copy(STRIPPED_HYBRID)
        fixture["tokenGeneral"] = self.load_spec_general("cgt-v1.hybrid.general.json")
        self.write_copy(STRIPPED_HYBRID, fixture)
        self.assert_drift([STRIPPED_HYBRID_LABEL], compared)

    def test_changed_delegator_token_of_a_fixture_is_drift(self) -> None:
        compared = self.baseline()
        for fixture_name, token_file in (
            ("da-compact-valid", "cgt-v1.jwt"),
            ("da-compact-fgc-valid", "cgt-v1.fgc.jwt"),
        ):
            with self.subTest(fixture=fixture_name):
                committed = (FIXTURES / f"{fixture_name}.json").read_bytes()
                fixture = self.load_copy(fixture_name)
                delegation = fixture["delegation"]
                fixture["delegation"] = {**delegation, "delegatorToken": altered(delegation["delegatorToken"])}
                self.write_copy(fixture_name, fixture)
                # The fixture's own token is untouched and still matches.
                self.assert_drift([f"{fixture_name}.delegation.delegatorToken == {token_file}"], compared)
                (self.root / "fixtures" / f"{fixture_name}.json").write_bytes(committed)

    def test_each_vendored_schema_changed_is_drift(self) -> None:
        compared = self.baseline()
        for name in self.schema_names:
            with self.subTest(schema=name):
                path = self.vendored / name
                committed = path.read_bytes()
                # The same JSON document in other bytes: the comparison is of bytes.
                path.write_bytes(committed + b"\n")
                self.assertEqual(json.loads(path.read_bytes()), json.loads(committed))
                self.assert_drift([f"{VENDORED_LABEL}/{name} == schemas/{name}"], compared)
                path.write_bytes(committed)

    def test_schema_changed_in_the_spec_is_drift(self) -> None:
        compared = self.baseline()
        name = "cgt-claims-v1.schema.json"
        path = self.spec / "schemas" / name
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema["title"] = str(schema.get("title", "")) + " (changed)"
        path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        self.assert_drift([f"{VENDORED_LABEL}/{name} == schemas/{name}"], compared)

    def test_changed_test_keys_are_drift(self) -> None:
        compared = self.baseline()
        for side, path in (
            ("suite", self.root / "vectors" / TEST_KEYS.name),
            ("spec", self.tokens / TEST_KEYS.name),
        ):
            with self.subTest(side=side):
                committed = path.read_bytes()
                path.write_bytes(committed + b"\n")
                self.assert_drift([TEST_KEYS_LABEL], compared)
                path.write_bytes(committed)

    def test_every_broken_pin_is_counted(self) -> None:
        compared = self.baseline()
        fixture = self.load_copy("bac-compact-valid")
        fixture["token"] = altered(fixture["token"])
        self.write_copy("bac-compact-valid", fixture)
        schema = self.vendored / "jose-header-v1.schema.json"
        schema.write_bytes(schema.read_bytes() + b"\n")
        keys = self.root / "vectors" / TEST_KEYS.name
        keys.write_bytes(keys.read_bytes() + b"\n")
        self.assert_drift(
            [
                "bac-compact-valid == bac-v1.jwt",
                f"{VENDORED_LABEL}/jose-header-v1.schema.json == schemas/jose-header-v1.schema.json",
                TEST_KEYS_LABEL,
            ],
            compared,
        )

    # -- 3. arguments and inputs that are missing or unreadable ------------

    def test_wrong_number_of_arguments_is_a_usage_error(self) -> None:
        for args in ((), (str(self.spec), str(self.spec))):
            with self.subTest(arguments=len(args)):
                proc = subprocess.run(
                    [sys.executable, str(self.script), *args],
                    cwd=self.tmp,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=300,
                )
                self.assertEqual(proc.returncode, 2, report(proc))
                self.assertIn(USAGE, proc.stdout, report(proc))
                self.assertEqual(pin_lines(proc), [], report(proc))
                self.assertNotIn(PASS_LINE, output(proc), report(proc))
                self.assertNotIn(TRACEBACK, output(proc), report(proc))

    def test_spec_checkout_that_does_not_exist_is_not_a_pass(self) -> None:
        missing = self.tmp / "no-such-checkout"
        self.assertFalse(missing.exists())
        self.assert_fails_without_passing(self.run_script(str(missing)), named=missing.name)

    def test_spec_checkout_that_is_a_file_is_not_a_pass(self) -> None:
        not_a_folder = self.tmp / "spec.txt"
        not_a_folder.write_text("not a checkout\n", encoding="utf-8")
        self.assert_fails_without_passing(self.run_script(str(not_a_folder)), named=not_a_folder.name)

    def test_empty_spec_checkout_is_not_a_pass(self) -> None:
        empty = self.tmp / "empty-checkout"
        empty.mkdir()
        self.assert_fails_without_passing(self.run_script(str(empty)))

    def test_each_file_missing_from_the_spec_checkout_is_not_a_pass(self) -> None:
        self.baseline()
        paths = [
            *(self.tokens / name for name in (*TOKEN_SOURCES, *GENERAL_SOURCES, TEST_KEYS.name)),
            *(self.spec / "schemas" / name for name in self.schema_names),
        ]
        for path in paths:
            with self.subTest(missing=str(path.relative_to(self.spec))):
                content = path.read_bytes()
                path.unlink()
                self.assert_fails_without_passing(self.run_script(), named=path.name)
                path.write_bytes(content)

    def test_file_missing_from_the_suite_is_not_a_pass(self) -> None:
        self.baseline()
        for path in (
            self.root / "fixtures" / "da-compact-valid.json",
            self.root / "fixtures" / f"{STRIPPED_HYBRID}.json",
            self.vendored / "da-claims-v1.schema.json",
            self.root / "vectors" / TEST_KEYS.name,
        ):
            with self.subTest(missing=str(path.relative_to(self.root))):
                content = path.read_bytes()
                path.unlink()
                self.assert_fails_without_passing(self.run_script(), named=path.name)
                path.write_bytes(content)

    def test_published_general_form_token_that_is_not_json_is_not_a_pass(self) -> None:
        for token_file in GENERAL_SOURCES:
            with self.subTest(token=token_file):
                path = self.tokens / token_file
                content = path.read_bytes()
                path.write_bytes(content[: len(content) // 2])
                self.assert_fails_without_passing(self.run_script())
                path.write_bytes(content)

    def test_fixture_without_the_member_it_is_compared_by_is_not_a_pass(self) -> None:
        fixture = self.load_copy("da-compact-valid")
        del fixture["delegation"]
        self.write_copy("da-compact-valid", fixture)
        self.assert_fails_without_passing(self.run_script())


if __name__ == "__main__":
    unittest.main()
