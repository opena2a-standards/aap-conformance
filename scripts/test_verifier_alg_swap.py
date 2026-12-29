#!/usr/bin/env python3
"""Tests that both reference verifiers reject every valid fixture once its alg is swapped for the other suite's alg.

test_alg_substitution.py covers an alg the verifiers do not support. These tests
cover one they do support, declared for a key of the other type: a verifier that
picked its verify routine from the header's alg and handed it the key the kid
names could raise there instead of rejecting. For each file in fixtures/ that
expects ACCEPT they write mutated copies to a temporary folder,

  - alg-swapped: one protected header declares the alg of the other key type.
    A compact token has one protected header; a General JSON token has one per
    entry of `signatures`, and each is swapped in turn;
  - algs-exchanged: for a hybrid token, the two entries whose algs differ
    declare each other's alg;

run each verifier over that folder, and check that it finishes without a stack
trace and observes a reject for every copy. Which reject category it gives is
not checked. A fixture on which a verifier raised is reported by its command
line as a verify error, without an observed verdict, so that fails here too.

The two alg names are read from the protected headers of the valid fixtures,
each with the type (`kty`) of the key its kid names. The tests fail if the valid
fixtures do not cover both key types.

The kid, every other header member, the payload and the signatures are as they
were. Only the token under test changes, not a delegator token or a presenter
proof the fixture also carries, and not `expected`, so the verifiers report each
copy as a FAIL; what is read here is the verdict they observed.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_verifier_alg_swap.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import copy
import itertools
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import test_alg_substitution as substitution  # noqa: E402

FIXTURES = REPO_ROOT / "fixtures"
# The two key types the README names: Ed25519 OKP and ML-DSA-65 AKP public JWKs.
KEY_TYPES = {"OKP", "AKP"}

# What a verifier prints as observed for a reject, whatever the category.
REJECT_RE = re.compile(r"REJECT\[[A-Z0-9_]+: .*\]")


def protected_headers(fixture: dict) -> list[str]:
    """The base64url protected headers of the token under test, in order."""
    # tokenForm selects the token the verifiers judge.
    if fixture.get("tokenForm") == "general":
        return [entry["protected"] for entry in fixture["tokenGeneral"]["signatures"]]
    return [fixture["token"].split(".")[0]]


def with_protected_headers(fixture: dict, headers: list[str]) -> dict:
    """A copy of `fixture` in which the token under test has the protected headers `headers`."""
    mutated = copy.deepcopy(fixture)
    if fixture.get("tokenForm") == "general":
        for entry, protected in zip(mutated["tokenGeneral"]["signatures"], headers, strict=True):
            entry["protected"] = protected
    else:
        [protected] = headers
        _, payload, signature = fixture["token"].split(".")
        mutated["token"] = f"{protected}.{payload}.{signature}"
    return mutated


def alg_and_key_type(protected: str, fixture: dict) -> tuple[str, str]:
    """The alg a protected header declares, and the `kty` of the key its kid names in the verifier's key set."""
    header = json.loads(base64.urlsafe_b64decode(protected + "=" * (-len(protected) % 4)))
    key_types = {key["kid"]: key["publicJwk"]["kty"] for key in fixture["verifierState"]["keys"]}
    return header["alg"], key_types[header["kid"]]


def swapped_copies(name: str, fixture: dict, other_alg: dict[str, str]) -> dict[str, dict]:
    """The mutated copies of the fixture file `name`, by the file name to give each.

    `other_alg` maps each of the two alg names to the other.
    """
    stem = name.removesuffix(".json")
    general = fixture.get("tokenForm") == "general"
    headers = protected_headers(fixture)
    algs = [alg_and_key_type(protected, fixture)[0] for protected in headers]
    swapped = [substitution.with_alg(protected, other_alg[alg]) for protected, alg in zip(headers, algs)]
    copies = {}
    for index in range(len(headers)):
        where = f"signatures-{index}" if general else "token"
        copies[f"{stem}.{where}.alg-swapped.json"] = with_protected_headers(
            fixture, [*headers[:index], swapped[index], *headers[index + 1 :]]
        )
    for first, second in itertools.combinations(range(len(headers)), 2):
        if algs[first] != algs[second]:
            # There are two algs, so to exchange them is to swap both.
            exchanged = [swapped[i] if i in (first, second) else protected for i, protected in enumerate(headers)]
            copies[f"{stem}.signatures-{first}-{second}.algs-exchanged.json"] = with_protected_headers(
                fixture, exchanged
            )
    return copies


class VerifierAlgSwapTest(unittest.TestCase):
    def test_both_verifiers_reject_every_valid_fixture_with_the_other_suites_alg(self) -> None:
        accepted = {}
        for path in sorted(FIXTURES.glob("*.json")):
            fixture = json.loads(path.read_text(encoding="utf-8"))
            if fixture["expected"]["verifyResult"].upper() == "ACCEPT":
                accepted[path.name] = fixture

        # The algs the valid fixtures declare for each key type.
        algs: dict[str, set[str]] = {}
        for fixture in accepted.values():
            for protected in protected_headers(fixture):
                alg, key_type = alg_and_key_type(protected, fixture)
                algs.setdefault(key_type, set()).add(alg)
        self.assertEqual(set(algs), KEY_TYPES, f"the valid fixtures under {FIXTURES} do not cover both key types")
        names = sorted(set().union(*algs.values()))
        self.assertEqual(len(names), 2, f"expected one alg for each key type, found {algs}")
        other_alg = {names[0]: names[1], names[1]: names[0]}

        copies: dict[str, dict] = {}
        for name, fixture in accepted.items():
            group = swapped_copies(name, fixture, other_alg)
            self.assertTrue(group, f"{name} has no protected header to swap the alg of")
            copies.update(group)
        self.assertTrue(
            any(name.endswith(".algs-exchanged.json") for name in copies), "no valid fixture is a hybrid token"
        )

        with tempfile.TemporaryDirectory() as tmp:
            for name, mutated in copies.items():
                (Path(tmp) / name).write_text(json.dumps(mutated), encoding="utf-8")
            runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in substitution.COMMANDS.items()
            }

        self.assertEqual(sorted(runs), ["node", "python"])
        for verifier, run in runs.items():
            stdout, stderr = run.stdout.decode("utf-8"), run.stderr.decode("utf-8", "replace")
            verdicts = substitution.observed_verdicts(stdout)
            with self.subTest(verifier=verifier, check="no crash"):
                self.assertNotRegex(stdout, substitution.STACK_TRACE_RE)
                self.assertNotRegex(stderr, substitution.STACK_TRACE_RE)
                last_line = (stdout.splitlines() or [""])[-1]
                self.assertRegex(last_line, rf"^summary: .* \({len(copies)} fixtures\)$", stderr[-2000:])
            for name in copies:
                with self.subTest(verifier=verifier, copy=name):
                    observed = verdicts.get(name, "(not reported)")
                    self.assertIsNotNone(REJECT_RE.fullmatch(observed), f"expected a reject, observed: {observed}")


if __name__ == "__main__":
    unittest.main()
