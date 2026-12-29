# aap-conformance: adding or changing a fixture

How a fixture is produced, which files change with it, and what to run
before opening a pull request. Back to the [README](../README.md); the
fields a fixture carries are described in
[Using the fixtures](using-the-fixtures.md). Every command on this page runs
from the repository root.

## How fixtures are produced

Every file in `fixtures/` is written by
[`scripts/generate-fixtures.mjs`](../scripts/generate-fixtures.mjs), never by
hand. To add or change a fixture, edit that script and run it:

```bash
npm install   # @noble/post-quantum, which the generator imports
node scripts/generate-fixtures.mjs
```

Run without arguments, the script rewrites every fixture and then
`MANIFEST.sha256`. With `--out <dir>` it writes both under that folder instead
and leaves the committed files alone;
`scripts/test_generator_reproduces_fixtures.py` runs it that way and compares
the result with `fixtures/` byte for byte.

- Each fixture is one `fixture(name, { ... })` call. The name becomes the
  file name under `fixtures/` and the last part of the fixture's `name`
  member; the object holds the other members.
- Tokens are signed in the script, by `mintCompact` (compact form) and
  `mintGeneral` (JWS General JSON Serialization), with a key chosen by its
  `kid`. The keys come from
  [`vectors/test-keys.json`](../vectors/test-keys.json), which holds each
  key's published test seed and public JWK. The script derives the public key
  from the seed and stops with an error when it is not the published one.
- The output is the same on every run: the seeds, the clock and the `jti`
  values (the `JTI` table) are constants, and both signature suites sign
  deterministically. CI runs the script again and fails when `fixtures/` or
  `MANIFEST.sha256` differs from what is committed, so an edit made directly
  to a fixture file does not last.
- The script deletes nothing. After renaming or removing a fixture, delete
  its old file and run the script again: the manifest lists every JSON
  file the script finds in `fixtures/`.

The ACCEPT fixtures that embed the spec repo's published tokens, and the
REJECT fixtures that reuse those tokens, must keep the published bytes. The
[scope page](scope.md) says where they come from, and
[`scripts/spec_pin_check.py`](../scripts/spec_pin_check.py) lists the ones CI
compares with the pinned spec commit. It compares `vectors/test-keys.json`
too, so a key added only in this repository fails CI.

## Files that change together

| File | When it changes | How | Held by |
|---|---|---|---|
| `MANIFEST.sha256` | any fixture's bytes change, or a fixture is added or removed | written by `scripts/generate-fixtures.mjs` | `scripts/test_manifest_pins.py` |
| `.gitattributes` | the manifest lists a path outside `fixtures/` and `schemas/vendor/` that no line covers | by hand: a line with the path or a pattern that matches it, and `-text` | `scripts/test_fixture_line_endings.py` |
| `conformance.json` | a fixture is added or removed, or its `name`, `fixtureType`, `tokenForm`, `spec`, `expected` outcome or `description` changes | run `python3 scripts/conformance_profile.py` | `scripts/test_conformance_profile.py` |
| `docs/scope.md` | a fixture is added, removed or renamed | by hand: exactly one row per fixture in the table under "What this suite verifies:", with the fixture's path in backticks | `scripts/test_conformance_profile.py` |
| `README.md` | the number of fixtures changes | by hand: both counts in the sample run's `summary:` line | `scripts/test_conformance_profile.py`, `scripts/test_readme_run_capture.py` |
| `docs/using-the-fixtures.md` | a fixture carries a top-level member, or a member at any depth under `verifierState`, that the page does not name | by hand: name the member in backticks, one under `verifierState` by its full path | `scripts/test_using_the_fixtures_doc.py` |

Three cases need more than the table says:

- The sample run in `README.md` also shows the entry of the first fixture in
  sorted order, as the verifiers print it. A new fixture that sorts before it
  takes its place there: copy its three lines from a run, since
  `scripts/test_readme_run_capture.py` runs both verifiers and compares the
  first entry each prints with the README's.
- Removing the last fixture that carries a `verifierState` member means
  removing that member from `docs/using-the-fixtures.md`.
- `scripts/test_scope_doc.py` holds the spec sections cited for
  `fixtures/da-compact-outlives-delegator.json`, in its `docs/scope.md` row
  and in `conformance.json`.

A fixture also declares its own schema validity, which
`scripts/schema_validation.py` compares with what it observes: `schemaValid`
for the claim set and, on a compact fixture, `headerSchemaValid` for the
protected header. A fixture that sets `claimSchemaRef` is checked against the
claim schema vendored for that spec commit under `schemas/vendor/`, and fails
when there is none.

To check `conformance.json`, the `docs/scope.md` table and the `README.md`
summary line together, without writing anything:

```bash
python3 scripts/conformance_profile.py --check
```

## Before opening a pull request

Install the dependencies. The first two commands are the README's; the third
installs what `scripts/schema_validation.py` imports, at the version CI asks
for:

```bash
npm install
pip install -r verifiers/python/requirements.txt
pip install "jsonschema>=4.21"
```

Then run the Node verifier, the Python verifier, the schema validation and
the unit tests. Each exits 0 when it passes:

```bash
node verifiers/node/verify.mjs fixtures
python3 verifiers/python/verify.py fixtures
python3 scripts/schema_validation.py
python3 -m unittest discover -s scripts -p 'test_*.py'
```

CI also runs gates these commands do not cover, such as the generator's byte
check and the comparison with the spec repo.
[Continuous verification](continuous-verification.md) lists the CI gates and
says how the unit tests are run.
