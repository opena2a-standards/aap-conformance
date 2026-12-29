# aap-conformance: using the fixtures against your own implementation

What each fixture carries, what a conforming verifier must match, a script
that runs your verifier over the whole set, and a command that checks a copy
of the set against `MANIFEST.sha256`. Back to the [README](../README.md); the
fixture inventory is in the [scope page](scope.md).

## Using the fixtures against your own implementation

The fixtures are implementation-neutral: read a fixture, feed
`token` (compact) or `tokenGeneral` (JWS General JSON Serialization) to your
verifier configured with `verifierState.keys` (Ed25519 OKP and ML-DSA-65
AKP public JWKs) and `verifierState.clockNumericDate`, and compare your
verdict with `expected`. `verifierState.clockNumericDate` is the
verification time in whole seconds, to be passed through as the fixture
gives it: a clock that is not a safe integer (absent, `null`, a boolean, a
string, a number with a fraction, or an integer outside ±(2^53 - 1))
rejects `CLOCK_INVALID` before the token is judged, and one written with a
zero fraction (`1780315501.0`) is that integer. The same reading holds
for the integers in a claim set and for `presentations`, the number of
times a fixture presents its token to one verifier: `"exp":1780315500.0`
is the NumericDate integer `1780315500`, not a claim-schema defect, and
`presentations: 2.0` presents the token twice. Where present, `verifierState.requiredSuites` is
the path's suite policy (§8.2) for a general-form token;
`delegation.delegatorToken` carries the immediate delegator's token (a CGT,
or a DA deeper in a chain) for the §5.2-§5.4 re-check — it is the delegator
only if its `sub` equals the DA's `act.sub` and, for a DA delegator, its
`act` equals the DA's `act.act` (RFC 8693 §4.1); a token that is not that
grant rejects `DELEGATOR_INVALID`, since checking it would re-check nothing;
and `presentation.proof` carries the presenter's signed-challenge proof
(`binding`, `challenge`, `jwk`, `signature`) for a token with `cnf`, which
rejects `CNF_MISMATCH` when the proof is absent or does not bind. A
conforming verifier matches the expected verdict on every fixture in `fixtures/` — and
rejects for the pinned reason, not just any reason.

The other members a fixture carries, and the objects that hold the inputs above:

- `fixtureType` is the token type: `ait`, `cgt`, `da` or `bac`. The reference
  verifiers check the claim set against the rules for that type, apply the
  60-second validity cap to a `bac` only and the delegator re-check to a `da`
  only.
- `tokenForm` says which member holds the token. For `general` the reference
  verifiers read `tokenGeneral` and apply `verifierState.requiredSuites`;
  otherwise (`compact`) they read `token`.
- `verifierState` is the object that holds the verifier's configuration: the
  keys, the clock and the suite policy.
- `verifierState.keys[].kid` is the name the reference verifiers keep the
  key under. A token whose protected header `kid` is not one of these
  rejects `UNKNOWN_KEY`.
- `verifierState.keys[].publicJwk` is the object that holds the key as a
  public JWK.
- `verifierState.keys[].publicJwk.kty` is the key type. For `AKP` the
  reference verifiers read the key as an ML-DSA key, from `alg` and `pub`;
  for any other value they read it as an Ed25519 key, from `x`.
- `verifierState.keys[].publicJwk.alg` names the suite of an `AKP` key
  (`ML-DSA-65`). A token whose header `alg` is not the suite of the key its
  `kid` names rejects `UNKNOWN_KEY`. The reference verifiers do not read it
  on an Ed25519 key, whose suite they take to be `EdDSA`.
- `verifierState.keys[].publicJwk.pub` is the base64url public key of an
  `AKP` key, which the reference verifiers verify an ML-DSA-65 signature
  against.
- `verifierState.keys[].publicJwk.x` is the base64url public key of an
  Ed25519 key, which the reference verifiers verify an EdDSA signature
  against.
- `verifierState.keys[].publicJwk.crv`, `verifierState.keys[].publicJwk.kid`
  and `verifierState.keys[].publicJwk.use` are informational: neither
  reference verifier reads them. In the fixtures `crv` is `Ed25519` on the
  `OKP` keys, `kid` repeats `verifierState.keys[].kid` and `use` is `sig`.
- `delegation` is the object that holds `delegation.delegatorToken`. The
  reference verifiers read it only when `fixtureType` is `da`.
- `presentation` is the object that holds `presentation.proof`. The reference
  verifiers read the proof only for a token with `cnf`.

`$schema`, `name`, `description` and `spec` are informational: neither
reference verifier reads them. `$schema` is a schema URL for the fixture
format, `name` is the fixture's identifier, `description` says in prose what
the fixture pins and the expected verdict, and `spec` lists the
specification sections it rests on.

The shape of a fixture file (its members, their types and the two forms of
`expected`) is given as a JSON Schema in
[`schemas/fixture.schema.json`](../schemas/fixture.schema.json), which every
fixture in `fixtures/` validates against.

A fixture's file name agrees with what the file holds in two ways, so you
can select fixtures by name. The part of the name before the first hyphen
is the token type, `ait`, `cgt`, `da` or `bac`, and equals the file's
`fixtureType`: the files named `da-*.json` are the fixtures for a DA
verifier. And every file whose name ends in `-valid.json` expects `ACCEPT`.
The second rule runs one way only: a fixture that expects `ACCEPT` can have
another ending, so `*-valid.json` selects only must-accept fixtures but not
necessarily all of them, and `expected` gives the whole must-accept set.
`scripts/test_fixture_names.py` holds every file in `fixtures/` to both
rules.

A CGT or DA `trust_class` is an ATX capability in one of two forms, and a
conforming verifier accepts both: the AIP §4.1 capability grammar, a
namespace optionally prefixed with the defining organization's domain, then
a colon and an action (`acme.com/orders:read`), and the legacy
`namespace:action` form (`orders:read`). Any other value, including either
form followed by a line break, rejects `CLAIM_SCHEMA`.

`schemaValid` and `headerSchemaValid` are for this repository's schema
check, not for your verifier: they declare whether the decoded claims and
protected header validate against the vendored AAP schemas. A fixture that
carries `claimSchemaRef` names the agent-authorization-protocol commit whose
claim schema its `schemaValid` refers to; the others refer to the pinned
set.

## Running your own verifier over the fixture set

This script gives every fixture in `fixtures/` to one function and compares
the verdict with the fixture's `expected`: `verifyResult` is `ACCEPT` or
`REJECT`, and a `REJECT` also pins the reject category in `rejectCategory`.
Save it as a `.py` file and run it with `python3` from the repository root:

```python
import json
import sys
from pathlib import Path

sys.path.insert(0, "verifiers/python")
from verify import verify_fixture


# REPLACE THIS FUNCTION with a call to your own verifier.
def my_verifier(fixture):
    """Return (accepted, category); category is None when accepted."""
    result = verify_fixture(fixture)
    return result.accepted, result.category


paths = sorted(Path("fixtures").glob("*.json"))
if not paths:
    sys.exit("no fixtures found: run this from the repository root")

mismatches = 0
for path in paths:
    fixture = json.loads(path.read_text(encoding="utf-8"))
    expected = fixture["expected"]
    want = (expected["verifyResult"] == "ACCEPT", expected.get("rejectCategory"))
    got = my_verifier(fixture)
    if got != want:
        mismatches += 1
        print(f"MISMATCH {path}: expected {want}, got {got}")

print(f"{len(paths)} fixtures, {mismatches} mismatches")
sys.exit(1 if mismatches else 0)
```

Replace `my_verifier`, which as printed calls the Python reference verifier
[in-process](how-it-works.md#calling-the-python-verifier-from-code) and so
needs `pip install -r verifiers/python/requirements.txt`, with a function
that calls your own verifier. It receives the whole fixture and returns a
tuple: whether the token was accepted, and the reject category or `None`. The
script prints a line for each fixture whose verdict or category differs, then
a count, and exits 1 when any fixture differs and 0 when none does.

## Checking a copied fixture set against the manifest

[`MANIFEST.sha256`](../MANIFEST.sha256) pins the bytes of every fixture in
`fixtures/`, of the test keys in `vectors/test-keys.json` and of the claim
schemas vendored for the fixtures that carry `claimSchemaRef`. Each line is a
SHA-256 digest in lowercase hex, two spaces and a path from the repository
root. If you copied or vendored the fixtures into your own project, keep the
manifest and the files it lists at those same paths, and run this from the
root of the copy, the folder that holds `MANIFEST.sha256`:

```bash
python3 -c '
import hashlib, pathlib, sys

entries = pathlib.Path("MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
failed = 0
for entry in entries:
    digest, name = entry.split("  ", 1)
    path = pathlib.Path(name)
    if not path.is_file():
        problem = "MISSING"
    elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        problem = "CHANGED"
    else:
        continue
    failed += 1
    print(problem, name)
print(f"{len(entries)} files checked, {failed} failed")
sys.exit(1 if failed or not entries else 0)
'
```

- A passing run prints one line, `N files checked, 0 failed`, where N is the
  number of files the manifest lists, and exits 0.
- A failing run prints a line for each file that differs, `CHANGED` and its
  path, or `MISSING` and its path when the copy does not have it, then the
  count, and exits 1. Without a `MANIFEST.sha256` in the folder it is run
  from, the command stops with a Python error and also exits 1.

A file reported as `CHANGED` that nobody edited has often had its line endings
converted on checkout; the digests are of the bytes as committed here. The
command compares the copy with the manifest beside it, so it does not report
a file the manifest does not list, or a manifest that was itself changed.

The manifest is in the format `sha256sum` and `shasum` read, so where one of
them is installed, `sha256sum -c MANIFEST.sha256` or
`shasum -a 256 -c MANIFEST.sha256` makes the same check, with its own output.
