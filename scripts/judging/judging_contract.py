#!/usr/bin/env python3
"""Judging contract of the two reference verifiers' CLIs.

A fixture pins its verdict in `expected.verifyResult`, ACCEPT or REJECT
(compared without case). One that carries neither pins nothing, so no result
can meet it: both CLIs must report it as FAIL. Judging it as "not ACCEPT,
therefore REJECT" would pass it whenever its token rejects, for any reason.

The contract writes copies of two committed fixtures to a temporary directory,
one whose token is accepted and one whose token is rejected, changes only what
each cell names, and runs both CLIs on them. It has four classes of cell:

  J1-J9   a fixture without a verdict, on both tokens: every one is a single
          FAIL line naming the reason, and the CLI exits 1
            J1  no `expected` member
            J2  `expected` is null
            J3  `expected` is not an object
            J4  `expected` is an empty object
            J5  `expected` without verifyResult, its other members kept
            J6  verifyResult is not a string
            J7  verifyResult is empty or blank
            J8  verifyResult is another word, or a verdict with more around it
            J9  the file is JSON but not an object
  M1      a fixture without a verdict between two sound ones: it alone is
          FAIL, and the fixtures around it are still judged
  C1-C3   controls, so that a CLI that fails everything does not pass
            C1  a fixture declared ACCEPT whose token is accepted is PASS
            C2  a fixture declared REJECT whose token is rejected is PASS
            C3  a fixture with the wrong verdict or reject category is FAIL
  parity  in every cell above, Node and Python print the same output and exit
          with the same code

Needs node, `npm install`, and the packages in verifiers/python/requirements.txt.
The Python verifier runs under the interpreter that runs this script or, when
that one lacks the packages, under the repository's .venv. A missing dependency
is an error, never a skip.

Usage:
    python3 scripts/judging/judging_contract.py

Exit codes: 0 = every cell holds, 1 = a cell does not hold or a verifier could
not be run.
"""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES = REPO_ROOT / "fixtures"
NODE_VERIFY = REPO_ROOT / "verifiers" / "node" / "verify.mjs"
PYTHON_VERIFY = REPO_ROOT / "verifiers" / "python" / "verify.py"
PYTHON_DEPENDENCIES = "import cryptography, dilithium_py"

ACCEPTED = "cgt-compact-valid"
REJECTED = "cgt-compact-bad-signature"
REJECTED_CATEGORY = "BAD_SIGNATURE"

NO_VERDICT = "(no verdict: expected.verifyResult is neither ACCEPT nor REJECT)"
ABSENT = object()

# One file of a cell: its name, its JSON value, and the line that must open its
# entry in the report, as (status, what follows the path).
File = tuple[str, Any, tuple[str, str]]


def load(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def with_expected(name: str, expected: Any) -> dict:
    """The committed fixture `name` with `expected` replaced, or removed for ABSENT."""
    fixture = load(name)
    del fixture["expected"]
    if expected is not ABSENT:
        fixture["expected"] = expected
    return fixture


def with_verdict(name: str, verdict: Any, **members: Any) -> dict:
    """The committed fixture `name` with verifyResult replaced, or removed for ABSENT."""
    expected = copy.deepcopy(load(name)["expected"])
    del expected["verifyResult"]
    if verdict is not ABSENT:
        expected["verifyResult"] = verdict
    expected.update(members)
    return with_expected(name, expected)


def cells() -> dict[str, tuple[str, list[File]]]:
    no_verdict = ("FAIL", f"[cgt]  {NO_VERDICT}")
    passes, fails = ("PASS", "[cgt]"), ("FAIL", "[cgt]")

    def on_both_tokens(make: Any, values: list[Any]) -> list[File]:
        return [
            (f"{n}-{token}", make(name, value), no_verdict)
            for n, value in enumerate(values)
            for token, name in (("accepted", ACCEPTED), ("rejected", REJECTED))
        ]

    return {
        "J1": ("no `expected` member", on_both_tokens(with_expected, [ABSENT])),
        "J2": ("`expected` is null", on_both_tokens(with_expected, [None])),
        "J3": (
            "`expected` is not an object",
            on_both_tokens(with_expected, ["REJECT", "ACCEPT", ["REJECT"], [], 0, True, False]),
        ),
        "J4": ("`expected` is an empty object", on_both_tokens(with_expected, [{}])),
        "J5": ("`expected` without verifyResult", on_both_tokens(with_verdict, [ABSENT])),
        "J6": (
            "verifyResult is not a string",
            on_both_tokens(with_verdict, [None, True, False, 0, ["REJECT"], ["ACCEPT"], {"REJECT": True}]),
        ),
        "J7": ("verifyResult is empty or blank", on_both_tokens(with_verdict, ["", " "])),
        "J8": (
            "verifyResult is another word",
            on_both_tokens(
                with_verdict, ["PASS", "FAIL", "REJECTED", "ACCEPTED", "REJECT ", " ACCEPT", "ACCEPT|REJECT"]
            ),
        ),
        "J9": (
            "the file is not an object",
            [
                (f"{n}-value", value, ("FAIL", f"[?]  {NO_VERDICT}"))
                for n, value in enumerate([None, [], ["REJECT"], "REJECT", 1, True])
            ],
        ),
        "M1": (
            "a fixture without a verdict between two sound ones",
            [
                ("a-accept", load(ACCEPTED), passes),
                ("b-no-verdict", with_verdict(REJECTED, ABSENT), no_verdict),
                ("c-reject", load(REJECTED), passes),
            ],
        ),
        "C1": (
            "declared ACCEPT, token accepted",
            [("0-upper", load(ACCEPTED), passes), ("1-lower", with_verdict(ACCEPTED, "accept"), passes)],
        ),
        "C2": (
            "declared REJECT, token rejected",
            [
                ("0-upper", load(REJECTED), passes),
                ("1-lower", with_verdict(REJECTED, "reject"), passes),
                ("2-no-category", with_expected(REJECTED, {"verifyResult": "REJECT"}), passes),
            ],
        ),
        "C3": (
            "wrong verdict or reject category",
            [
                ("0-accepted-declared-reject", with_expected(ACCEPTED, {"verifyResult": "REJECT"}), fails),
                ("1-rejected-declared-accept", with_expected(REJECTED, {"verifyResult": "ACCEPT"}), fails),
                ("2-wrong-category", with_verdict(REJECTED, "REJECT", rejectCategory="EXPIRED"), fails),
            ],
        ),
    }


def python_for_verifier() -> str | None:
    """An interpreter that has the Python verifier's packages, or None."""
    for candidate in (sys.executable, str(REPO_ROOT / ".venv" / "bin" / "python3")):
        if not candidate or not Path(candidate).exists():
            continue
        if subprocess.run([candidate, "-c", PYTHON_DEPENDENCIES], capture_output=True).returncode == 0:
            return candidate
    return None


def run(command: list[str], directory: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*command, str(directory)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )


def problems(proc: subprocess.CompletedProcess[str], directory: Path, files: list[File]) -> list[str]:
    """How one CLI's report on a cell differs from what the cell requires."""
    found = []
    lines = proc.stdout.splitlines()
    for name, _, (status, rest) in files:
        path = directory / f"{name}.json"
        want = f"{status}  {path}  {rest}"
        got = [line for line in lines if f"  {path}  " in line]
        if got != [want]:
            shown = " | ".join(line.replace(f"{directory}/", "") for line in got) or "no entry"
            found.append(f'{name}: want "{want.replace(f"{directory}/", "")}", got "{shown}"')
    failed = sum(status == "FAIL" for _, _, (status, _) in files)
    summary = f"summary: {len(files) - failed} pass, {failed} fail ({len(files)} fixtures)"
    if lines[-1:] != [summary]:
        found.append(f'want "{summary}", got "{lines[-1] if lines else "no output"}"')
    if proc.returncode != (1 if failed else 0):
        found.append(f"exit {proc.returncode}, want {1 if failed else 0}")
    if proc.stderr:
        found.append(f"stderr: {proc.stderr.strip().splitlines()[-1]}")
    return found


def main() -> int:
    node = shutil.which("node")
    python = python_for_verifier()
    if node is None:
        sys.stderr.write("[judging] node is not on PATH\n")
    elif not (REPO_ROOT / "node_modules" / "@noble" / "post-quantum").is_dir():
        sys.stderr.write("[judging] the Node verifier's dependency is not installed (npm install)\n")
        node = None
    if python is None:
        sys.stderr.write(
            "[judging] the Python verifier's packages are not installed "
            "(pip install -r verifiers/python/requirements.txt)\n"
        )
    if node is None or python is None:
        return 1
    commands = {"node": [node, str(NODE_VERIFY)], "python": [python, str(PYTHON_VERIFY)]}

    broken = 0
    differing: list[str] = []
    contract = cells()
    with tempfile.TemporaryDirectory() as tmp:
        for cell, (title, files) in contract.items():
            directory = Path(tmp) / cell
            directory.mkdir()
            for name, value, _ in files:
                (directory / f"{name}.json").write_text(json.dumps(value) + "\n", encoding="utf-8")
            procs = {name: run(command, directory) for name, command in commands.items()}
            found = [f"{name}: {p}" for name, proc in procs.items() for p in problems(proc, directory, files)]
            print(f"{'FAIL' if found else 'ok  '}  {cell:6s}  {title} ({len(files)} files)")
            for problem in found:
                print(f"        {problem}")
            broken += bool(found)
            a, b = procs["node"], procs["python"]
            if (a.returncode, a.stdout) != (b.returncode, b.stdout):
                differing.append(f"{cell}: node exit {a.returncode}, python exit {b.returncode}, outputs differ")

    print(f"{'FAIL' if differing else 'ok  '}  parity  Node and Python give the same output and exit code in every cell")
    for difference in differing:
        print(f"        {difference}")
    broken += bool(differing)

    print()
    print(f"judging contract: {'FAIL' if broken else 'PASS'} ({len(contract) + 1 - broken} of {len(contract) + 1} cells hold)")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
