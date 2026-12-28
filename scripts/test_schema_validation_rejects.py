#!/usr/bin/env python3
"""Tests that scripts/schema_validation.py does not exit 0 once a document it validates breaks its schema.

The repository's check runs three programs: the Node verifier, the Python
verifier and scripts/schema_validation.py. scripts/test_verifier_exit_status.py
holds the exit status of the two verifiers; this file holds the third. A
schema_validation.py that passed whatever it read would leave the check green
with no token content checked against the vendored AAP-SPEC schemas.

What the script validates, per fixtures/*.json, is the content of the token the
fixture carries, not the fixture file (schemas/fixture.schema.json is
scripts/test_fixture_schema.py's business):

  - the decoded claim set, against the claim schema of its fixtureType under
    schemas/vendor/agent-authorization-protocol/, or under the folder vendored
    for the commit the fixture names in `claimSchemaRef`;
  - the decoded protected header of a compact token, against
    jose-header-v1.schema.json;
  - the container of a general-form token, against jws-general-v1.schema.json.

The script finds all of that beside itself (its root is the parent of the
folder it is in), so each test copies the script, schemas/vendor/ and
fixtures/*.json into a temporary folder and runs the copy there with the
interpreter that runs the tests. The working tree is only read. The tests check
that:

  - over the untouched copy the script exits 0, with one summary line that
    counts no mismatch over every fixture;
  - after one document in one fixture of the copy is changed so that it no
    longer fits its schema, while the fixture still declares it valid, the
    script exits nonzero and prints a FAIL line that names that fixture, and no
    FAIL line for any other.

The breaks cover a required member removed and a member given the wrong type,
in each of the three kinds of document, and a claim set checked against the
schemas of a `claimSchemaRef` commit. Each test first confirms with jsonschema
itself that the document fitted its schema before the change and does not
after, so a script that exits 0 on it is at fault, not the test. The signature
of an altered token no longer verifies; the script does not look at signatures.

Needs the `jsonschema` package, as the script does.

Usage:
    python3 scripts/test_schema_validation_rejects.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Callable

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "schema_validation.py"
VENDORED_SCHEMAS = REPO_ROOT / "schemas" / "vendor"
PINNED_SCHEMAS = VENDORED_SCHEMAS / "agent-authorization-protocol"
FIXTURES = REPO_ROOT / "fixtures"

SUMMARY = re.compile(r"^summary: (\d+) mismatches \((\d+) fixtures\)$")
TRACEBACK = "Traceback (most recent call last)"


def b64url_decode(segment: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def b64url_encode(document: dict) -> str:
    encoded = json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(encoded).rstrip(b"=").decode("ascii")


def without(member: str) -> Callable[[dict], dict]:
    """A change that removes `member` from a document."""

    def change(document: dict) -> dict:
        if member not in document:
            raise AssertionError(f"the document has no member {member!r} to remove")
        return {name: value for name, value in document.items() if name != member}

    return change


def retyped(member: str, value: object) -> Callable[[dict], dict]:
    """A change that gives `member` of a document a value of another JSON type."""

    def change(document: dict) -> dict:
        if member not in document:
            raise AssertionError(f"the document has no member {member!r} to retype")
        if type(document[member]) is type(value):
            raise AssertionError(f"{member!r} is already of type {type(value).__name__}")
        return {**document, member: value}

    return change


def schema_fits(schema_path: Path, document: object) -> bool:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    return not list(Draft202012Validator(schema).iter_errors(document))


def tree_digest() -> str:
    """A digest of every file the tests copy, to show the working tree is left as it was."""
    digest = hashlib.sha256()
    paths = [SCRIPT, *sorted(FIXTURES.glob("*.json")), *sorted(p for p in VENDORED_SCHEMAS.rglob("*") if p.is_file())]
    for path in paths:
        digest.update(str(path.relative_to(REPO_ROOT)).encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def report(proc: subprocess.CompletedProcess[str]) -> str:
    return f"exit {proc.returncode}\nstdout:\n{proc.stdout[-3000:]}\nstderr:\n{proc.stderr[-2000:]}"


class SchemaValidationRejectsTest(unittest.TestCase):
    """python3 scripts/schema_validation.py, run on a temporary copy of what it reads."""

    def setUp(self) -> None:
        self.assertTrue(SCRIPT.is_file(), f"{SCRIPT} is missing")
        self.fixture_names = sorted(path.name for path in FIXTURES.glob("*.json"))
        self.assertTrue(self.fixture_names, f"no fixtures under {FIXTURES}")
        self.digest_before = tree_digest()

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "scripts").mkdir()
        self.script = self.root / "scripts" / SCRIPT.name
        shutil.copyfile(SCRIPT, self.script)
        shutil.copytree(VENDORED_SCHEMAS, self.root / "schemas" / "vendor")
        (self.root / "fixtures").mkdir()
        for name in self.fixture_names:
            shutil.copyfile(FIXTURES / name, self.root / "fixtures" / name)
        self.assertNotIn(REPO_ROOT, [self.root, *self.root.parents], "the temporary folder is inside the working tree")

    def tearDown(self) -> None:
        self.assertEqual(tree_digest(), self.digest_before, "a test changed a file of the working tree")

    def run_script(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(self.script)],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=300,
        )

    def summaries(self, proc: subprocess.CompletedProcess[str]) -> list[tuple[int, int]]:
        """The (mismatches, fixtures) counts of each summary line `proc` printed."""
        matches = (SUMMARY.match(line) for line in proc.stdout.splitlines())
        return [(int(match.group(1)), int(match.group(2))) for match in matches if match]

    def fail_lines(self, proc: subprocess.CompletedProcess[str]) -> list[str]:
        return [line for line in proc.stdout.splitlines() if line.startswith("FAIL")]

    def load_copy(self, name: str) -> dict:
        self.assertIn(name, self.fixture_names, f"fixtures/{name} is not a committed fixture")
        return json.loads((self.root / "fixtures" / name).read_text(encoding="utf-8"))

    def write_copy(self, name: str, fixture: dict) -> None:
        (self.root / "fixtures" / name).write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")

    def claim_schema(self, fixture: dict) -> Path:
        """The claim schema the script checks `fixture`'s claim set against."""
        filename = f"{fixture['fixtureType']}-claims-v1.schema.json"
        ref = fixture.get("claimSchemaRef")
        if ref is None:
            return PINNED_SCHEMAS / filename
        return PINNED_SCHEMAS.with_name(f"{PINNED_SCHEMAS.name}-{ref[:12]}") / filename

    def assert_break_bites(self, name: str, schema: Path, before: object, after: object) -> None:
        """The document fitted `schema` before the change and does not after: the break is real."""
        self.assertTrue(schema.is_file(), f"{schema} is missing")
        self.assertTrue(schema_fits(schema, before), f"{name}: the committed document does not fit {schema.name}")
        self.assertFalse(schema_fits(schema, after), f"{name}: the changed document still fits {schema.name}")

    def break_claims(self, name: str, change: Callable[[dict], dict]) -> None:
        """Apply `change` to the claim set of the token in the copy of fixtures/`name`."""
        fixture = self.load_copy(name)
        self.assertIs(fixture["schemaValid"], True, f"{name} does not declare its claim set valid")
        if fixture["tokenForm"] == "general":
            claims = b64url_decode(fixture["tokenGeneral"]["payload"])
            changed = change(claims)
            fixture["tokenGeneral"] = {**fixture["tokenGeneral"], "payload": b64url_encode(changed)}
        else:
            header, payload, signature = fixture["token"].split(".")
            claims = b64url_decode(payload)
            changed = change(claims)
            fixture["token"] = ".".join((header, b64url_encode(changed), signature))
        self.assert_break_bites(name, self.claim_schema(fixture), claims, changed)
        self.write_copy(name, fixture)

    def break_header(self, name: str, change: Callable[[dict], dict]) -> None:
        """Apply `change` to the protected header of the compact token in the copy of fixtures/`name`."""
        fixture = self.load_copy(name)
        self.assertEqual(fixture["tokenForm"], "compact", f"{name} is not a compact fixture")
        self.assertIs(fixture["headerSchemaValid"], True, f"{name} does not declare its header valid")
        header, payload, signature = fixture["token"].split(".")
        decoded = b64url_decode(header)
        changed = change(decoded)
        fixture["token"] = ".".join((b64url_encode(changed), payload, signature))
        self.assert_break_bites(name, PINNED_SCHEMAS / "jose-header-v1.schema.json", decoded, changed)
        self.write_copy(name, fixture)

    def break_general_container(self, name: str, change: Callable[[dict], dict]) -> None:
        """Apply `change` to the general-form container in the copy of fixtures/`name`."""
        fixture = self.load_copy(name)
        self.assertEqual(fixture["tokenForm"], "general", f"{name} is not a general-form fixture")
        container = fixture["tokenGeneral"]
        changed = change(container)
        fixture["tokenGeneral"] = changed
        self.assert_break_bites(name, PINNED_SCHEMAS / "jws-general-v1.schema.json", container, changed)
        self.write_copy(name, fixture)

    def assert_rejects(self, name: str, what: str) -> None:
        """The script, run on the copy, exits nonzero and reports fixtures/`name`, and it alone, as failing `what`."""
        proc = self.run_script()
        self.assertNotEqual(proc.returncode, 0, f"the script exits 0 on a broken {what} in {name}\n{report(proc)}")
        # A negative status is a signal, and a traceback is a crash: neither is
        # the script reporting the document.
        self.assertGreater(proc.returncode, 0, report(proc))
        self.assertNotIn(TRACEBACK, proc.stdout + "\n" + proc.stderr, report(proc))

        fails = self.fail_lines(proc)
        self.assertEqual(len(fails), 1, f"expected one FAIL line, for {name}\n{report(proc)}")
        self.assertTrue(fails[0].startswith(f"FAIL  {name} ("), f"the FAIL line does not name {name}\n{report(proc)}")
        self.assertIn(what, fails[0], report(proc))
        self.assertIn("declared=valid, observed=invalid", fails[0], report(proc))
        self.assertEqual(self.summaries(proc), [(1, len(self.fixture_names))], report(proc))

    def test_untouched_copy_exits_zero(self) -> None:
        proc = self.run_script()
        self.assertEqual(proc.returncode, 0, report(proc))
        self.assertEqual(self.fail_lines(proc), [], report(proc))
        self.assertEqual(self.summaries(proc), [(0, len(self.fixture_names))], report(proc))
        self.assertNotIn(TRACEBACK, proc.stdout + "\n" + proc.stderr, report(proc))
        # Every fixture of the copy was read: each has at least one PASS line.
        passed = {line.split()[1] for line in proc.stdout.splitlines() if line.startswith("PASS")}
        self.assertEqual(sorted(passed), self.fixture_names, report(proc))

    def test_claim_set_without_a_required_member_is_rejected(self) -> None:
        self.break_claims("cgt-compact-valid.json", without("exp"))
        self.assert_rejects("cgt-compact-valid.json", "cgt-claims")

    def test_claim_set_with_a_member_of_the_wrong_type_is_rejected(self) -> None:
        self.break_claims("ait-compact-valid.json", retyped("exp", "1780318800"))
        self.assert_rejects("ait-compact-valid.json", "ait-claims")

    def test_each_claim_schema_rejects_a_claim_set_without_its_jti(self) -> None:
        # One fixture per fixtureType, so each of the four claim schemas is seen to bite.
        for name in ("ait-compact-valid.json", "cgt-compact-valid.json", "da-compact-valid.json", "bac-compact-valid.json"):
            with self.subTest(fixture=name):
                committed = (FIXTURES / name).read_bytes()
                fixture_type = json.loads(committed)["fixtureType"]
                self.break_claims(name, without("jti"))
                self.assert_rejects(name, f"{fixture_type}-claims")
                (self.root / "fixtures" / name).write_bytes(committed)

    def test_claim_set_of_a_general_form_token_with_a_member_of_the_wrong_type_is_rejected(self) -> None:
        self.break_claims("cgt-general-valid.json", retyped("issuer_chain", "did:opena2a:authority:opena2a.org"))
        self.assert_rejects("cgt-general-valid.json", "cgt-claims")

    def test_claim_set_checked_at_a_claim_schema_ref_is_rejected(self) -> None:
        name = "da-compact-domain-trust-class-valid.json"
        ref = self.load_copy(name).get("claimSchemaRef")
        self.assertIsInstance(ref, str, f"{name} names no claimSchemaRef")
        self.break_claims(name, retyped("max_depth", "1"))
        self.assert_rejects(name, f"da-claims at {ref[:12]}")

    def test_header_without_a_required_member_is_rejected(self) -> None:
        self.break_header("da-compact-valid.json", without("kid"))
        self.assert_rejects("da-compact-valid.json", "jose-header")

    def test_header_with_a_member_of_the_wrong_type_is_rejected(self) -> None:
        self.break_header("bac-compact-valid.json", retyped("kid", 1))
        self.assert_rejects("bac-compact-valid.json", "jose-header")

    def test_general_container_without_a_required_member_is_rejected(self) -> None:
        self.break_general_container("cgt-hybrid-general-valid.json", without("signatures"))
        self.assert_rejects("cgt-hybrid-general-valid.json", "jws-general container")

    def test_general_container_with_a_member_of_the_wrong_type_is_rejected(self) -> None:
        name = "cgt-general-valid.json"
        first = self.load_copy(name)["tokenGeneral"]["signatures"][0]
        self.break_general_container(name, retyped("signatures", first))
        self.assert_rejects(name, "jws-general container")


if __name__ == "__main__":
    unittest.main()
