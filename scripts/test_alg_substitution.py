#!/usr/bin/env python3
"""Tests that both reference verifiers reject every valid fixture once its alg is set to none or to an unlisted alg.

The fixture set pins an unknown alg in one compact token per token type. These
tests hold the same for every valid token the set carries, whatever its type,
form and suite: for each file in fixtures/ that expects ACCEPT they write
mutated copies to a temporary folder,
one for each of these changes to a protected header,

  - alg-none-signature-empty: `alg` is "none" and the signature is empty;
  - alg-none-signature-kept: `alg` is "none" and the signature is as it was;
  - alg-unlisted-signature-kept: `alg` is "HS256", which the suite registry
    does not list, and the signature is as it was;

run each verifier over that folder, and check that it finishes without a stack
trace and observes a reject for every copy. The reject category is checked too:
a changed header also breaks the signature, so UNKNOWN_ALG, not BAD_SIGNATURE,
is what shows that the alg itself was refused. An empty signature is
MALFORMED_TOKEN, which the check order both verifiers pin puts before the alg.

A compact token has one protected header. A General JSON token has one per entry
of `signatures`, and each is changed in turn, so both signatures of a hybrid
token are covered.

Only the token under test changes, not a delegator token or a presenter proof
the fixture also carries, and not `expected`, so the verifiers report each copy
as a FAIL; what is read here is the verdict they observed.

Every file the tests write is in a temporary folder; fixtures/ is only read.

The tests need the Python verifier's dependencies
(verifiers/python/requirements.txt) installed for the interpreter that runs
them, node on PATH and the Node dependency installed (`npm install`). They
fail, rather than skip, without them.

Usage:
    python3 scripts/test_alg_substitution.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
COMMANDS = {
    "node": ["node", str(REPO_ROOT / "verifiers" / "node" / "verify.mjs")],
    "python": [sys.executable, str(REPO_ROOT / "verifiers" / "python" / "verify.py")],
}
# Each mutation by name: the alg to declare, whether the signature is kept, and
# the reject category the pinned check order gives.
MUTATIONS = {
    "alg-none-signature-empty": ("none", False, "MALFORMED_TOKEN"),
    "alg-none-signature-kept": ("none", True, "UNKNOWN_ALG"),
    "alg-unlisted-signature-kept": ("HS256", True, "UNKNOWN_ALG"),
}

ENTRY_RE = re.compile(r"(?:PASS|FAIL)  (.+\.json)  [\[(]")
OBSERVED_PREFIX = "       observed: "
# The first line of a Python traceback, or a frame of a Node stack trace.
STACK_TRACE_RE = re.compile(r"^(?:Traceback \(most recent call last\)|\s+at \S)", re.MULTILINE)


def with_alg(protected: str, alg: str) -> str:
    """The base64url protected header `protected` with its `alg` replaced, every other member kept in place."""
    header = json.loads(base64.urlsafe_b64decode(protected + "=" * (-len(protected) % 4)))
    if "alg" not in header or header["alg"] == alg:
        raise ValueError(f"the protected header {header} has no alg to replace with {alg}")
    header["alg"] = alg
    encoded = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(encoded).rstrip(b"=").decode("ascii")


def mutated_copies(name: str, fixture: dict) -> dict[str, tuple[dict, str]]:
    """The mutated copies of the fixture file `name`, each with its reject category, by the file name to give it."""
    stem = name.removesuffix(".json")
    copies: dict[str, tuple[dict, str]] = {}
    for mutation, (alg, keep_signature, category) in MUTATIONS.items():
        # tokenForm selects the token the verifiers judge.
        if fixture.get("tokenForm") == "general":
            for index in range(len(fixture["tokenGeneral"]["signatures"])):
                mutated = copy.deepcopy(fixture)
                entry = mutated["tokenGeneral"]["signatures"][index]
                entry["protected"] = with_alg(entry["protected"], alg)
                if not keep_signature:
                    entry["signature"] = ""
                copies[f"{stem}.signatures-{index}.{mutation}.json"] = (mutated, category)
        else:
            header, payload, signature = fixture["token"].split(".")
            mutated = copy.deepcopy(fixture)
            mutated["token"] = f"{with_alg(header, alg)}.{payload}.{signature if keep_signature else ''}"
            copies[f"{stem}.token.{mutation}.json"] = (mutated, category)
    return copies


def observed_verdicts(stdout: str) -> dict[str, str]:
    """What a verifier observed for each file, by file name, from its standard output.

    A file it reported without an observed verdict (a load or verify error) maps
    to the line that reports it.
    """
    verdicts: dict[str, str] = {}
    current = None
    for line in stdout.splitlines():
        entry = ENTRY_RE.match(line)
        if entry:
            current = Path(entry[1]).name
            verdicts[current] = line
        elif current is not None and line.startswith(OBSERVED_PREFIX):
            verdicts[current] = line.removeprefix(OBSERVED_PREFIX)
    return verdicts


class AlgSubstitutionTest(unittest.TestCase):
    def test_both_verifiers_reject_every_mutated_copy_of_every_accept_fixture(self) -> None:
        fixtures = {path.name: json.loads(path.read_text(encoding="utf-8")) for path in sorted(FIXTURES.glob("*.json"))}
        accept = [name for name, fixture in fixtures.items() if fixture["expected"]["verifyResult"].upper() == "ACCEPT"]
        self.assertGreater(len(accept), 0, f"no fixture under {FIXTURES} expects ACCEPT")
        copies = {name: mutated_copies(name, fixtures[name]) for name in accept}

        with tempfile.TemporaryDirectory() as tmp:
            for group in copies.values():
                for copy_name, (mutated, _) in group.items():
                    (Path(tmp) / copy_name).write_text(json.dumps(mutated), encoding="utf-8")
            runs = {
                verifier: subprocess.run([*command, tmp], cwd=REPO_ROOT, capture_output=True, timeout=300)
                for verifier, command in COMMANDS.items()
            }

        total = sum(len(group) for group in copies.values())
        for verifier, run in runs.items():
            stdout, stderr = run.stdout.decode("utf-8"), run.stderr.decode("utf-8", "replace")
            verdicts = observed_verdicts(stdout)
            with self.subTest(verifier=verifier, check="no crash"):
                self.assertNotRegex(stderr, STACK_TRACE_RE)
                last_line = (stdout.splitlines() or [""])[-1]
                self.assertRegex(last_line, rf"^summary: .* \({total} fixtures\)$", stderr[-2000:])
            covered = set()
            for name, group in copies.items():
                for copy_name, (_, category) in group.items():
                    with self.subTest(verifier=verifier, copy=copy_name):
                        observed = verdicts.get(copy_name, "(not reported)")
                        self.assertTrue(
                            observed.startswith(f"REJECT[{category}: "),
                            f"expected a reject with {category}, observed: {observed}",
                        )
                if group and group.keys() <= verdicts.keys():
                    covered.add(name)
            with self.subTest(verifier=verifier, check="coverage"):
                self.assertEqual(len(covered), len(accept), "not every fixture that expects ACCEPT was covered")


if __name__ == "__main__":
    unittest.main()
