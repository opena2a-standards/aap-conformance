# aap-conformance: how it works

Why the reference verifiers are a Node and Python pair, what their exit codes
and output streams say, and how a program calls the Node verifier or the
Python verifier in-process. Back to the [README](../README.md).

## The reference verifiers

The verifier pair is Node + Python deliberately (the
[a2a-idf-conformance](https://github.com/opena2a-standards/a2a-idf-conformance)
precedent, not the Go pair of atp-conformance): the AAP reference broker
([Secretless](https://github.com/opena2a-org/secretless-ai), `src/broker/cpi/assertion.ts`)
is TypeScript, so the Node verifier exercises the same `node:crypto` JOSE
primitives the reference mints with, and the Python verifier mirrors the
spec repo's fixture generator from the verification side.

## Exit codes and piped output

Both command lines, `node verifiers/node/verify.mjs <path>` and
`python3 verifiers/python/verify.py <path>`, give the same exit code and use
the same streams:

| Case | Exit code | Standard output | Standard error |
| --- | --- | --- | --- |
| Every fixture passes | 0 | entries and summary line | empty |
| At least one entry is `FAIL` | 1 | entries and summary line | empty |
| The path does not exist | 2 | empty | error message |
| Every fixture passes, output piped to a reader that has closed | 0 | not read | empty |
| At least one entry is `FAIL`, output piped to a reader that has closed | 1 | not read | empty |

`PASS` and `FAIL` entries both go to standard output, so a CI step reads the
verdict from the exit code, not from whether standard error is empty. A reader
that closes early, such as `head`, does not change the verifier's exit code,
and a slow reader that reads to the end gets all the output.

A shell reports the exit code of the last command of a pipe, which is not the
verifier's. In bash, `set -o pipefail` lets the verifier's failure through:

```bash
set -o pipefail
node verifiers/node/verify.mjs fixtures | head -3
```

## When a run cannot read its fixtures

A path that does not exist ends the run with exit code 2 and nothing on
standard output, as the table above says. A path that exists can still hold
something the verifier cannot read:

| Case | Verifier | Exit code | Standard output | Standard error |
| --- | --- | --- | --- | --- |
| A fixture file cannot be opened | both | 1 | entries, load error and summary line | empty |
| A fixture file is not JSON | both | 1 | entries, load error and summary line | empty |
| The folder holds no `.json` file | both | 2 | empty | `no fixture *.json files found` |
| The folder cannot be listed | Node | 2 | empty | `error: EACCES: permission denied, scandir '<folder>'` |
| The folder cannot be listed | Python before 3.14 | 1 | empty | traceback ending `PermissionError: [Errno 13] Permission denied: '<folder>/fixtures'` |
| The folder cannot be listed | Python 3.14 or later | 2 | empty | `no fixture *.json files found` |

A file that cannot be read is therefore reported on standard output, not on
standard error. Its entry is one line, without the `expected:` and `observed:`
lines of the others:

```text
FAIL  <path>  (load error: <reason>)
```

The summary line counts it as a failure, and the run goes on to the other
files. Exit code 2 means that no fixture was checked. The wording of
`<reason>`, and of the message for a path that does not exist, comes from each
verifier's runtime and differs between the two.

On a folder that cannot be listed the two verifiers differ, and the Python
verifier differs with the version of Python that runs it. It first looks for a
`fixtures` folder inside the one it was given. Before Python 3.14, which
includes the 3.12 that CI runs, that look raises a `PermissionError` the
verifier does not catch: the run ends with Python's traceback on standard
error and with exit code 1, the code of a run with a `FAIL` entry, though no
fixture was checked. Exit code 1 therefore reports `FAIL` entries only when
standard output holds the summary line.

## Calling the Node verifier from code

`verifiers/node/verify.mjs` is a module as well as the CLI. It exports
`verifyFixture` and `verifyPresentation`, the verification the CLI performs
for each fixture, and importing it from another script does not start the
CLI. Saved as a `.mjs` file at the repository root and run with `node` after
`npm install`, this script:

```js
import { readFileSync } from "node:fs";
import { verifyFixture } from "./verifiers/node/verify.mjs";

for (const name of ["cgt-compact-valid", "cgt-compact-expired"]) {
  const input = JSON.parse(readFileSync(`fixtures/${name}.json`, "utf8"));
  const { accepted, category, reason } = verifyFixture(input);
  console.log(name, accepted ? "ACCEPT" : `REJECT ${category}: ${reason}`);
}
```

prints:

```text
cgt-compact-valid ACCEPT
cgt-compact-expired REJECT EXPIRED: token expired (exp 1780315500 <= clock 1780315501)
```

The input carries the fields [Using the fixtures](using-the-fixtures.md)
lists, plus the token's type in `fixtureType` (`ait`, `cgt`, `da` or `bac`),
its form in `tokenForm` (`compact` or `general`) and, optionally, the number
of times to present it in `presentations`; `expected` is not read. The
result is `{ accepted, category, reason }`, with `category` `null` and
`reason` empty on ACCEPT. The verifier reads no clock: pass the
verification time as `verifierState.clockNumericDate`, in whole seconds. A
value that is not a safe integer (absent, `null`, a boolean, a string, a
number with a fraction, or an integer outside ±(2^53 - 1)) is rejected with
category `CLOCK_INVALID` before the token is read, and a number written with
a zero fraction, such as `1780315501.0`, is read as that integer; so is
one in the claim set (`"exp":1780315500.0`) or in `presentations` (`2.0`),
in both verifiers.
`verifyFixture` presents the token
`presentations` times (once when the field is absent or not an integer)
against a new jti cache and returns the last result; an integer below 1
throws a `RangeError` (`presentations must be at least 1`) instead of
returning a result. To detect a jti replayed across calls (AAP-SPEC §8.1),
keep one `Map` and pass it as `verifyPresentation(input, jtiCache)`, which
presents the token once and does not read `presentations`.

## Calling the Python verifier from code

`verifiers/python/verify.py` is a module as well as the CLI. It defines
`verify_fixture` and `verify_presentation`, the verification the CLI performs
for each fixture, and importing it from another script does not start the
CLI. The file is not an installed package, so the importing program puts its
folder on `sys.path`. Saved as a `.py` file and run with `python3` from the
repository root after `pip install -r verifiers/python/requirements.txt`,
this script:

```python
import json
import sys

sys.path.insert(0, "verifiers/python")
from verify import verify_fixture

for name in ("cgt-compact-valid", "cgt-compact-expired"):
    with open(f"fixtures/{name}.json", encoding="utf-8") as handle:
        fixture = json.load(handle)
    result = verify_fixture(fixture)
    print(name, "ACCEPT" if result.accepted else f"REJECT {result.category}: {result.reason}")
```

prints:

```text
cgt-compact-valid ACCEPT
cgt-compact-expired REJECT EXPIRED: token expired (exp 1780315500 <= clock 1780315501)
```

The input is the same as the Node verifier's, as a `dict`. The result is a
`Result` with the attributes `accepted`, `category` and `reason`, with
`category` `None` and `reason` empty on ACCEPT. `verify_fixture` presents the
token `presentations` times against a new jti cache and returns the last
result; an integer below 1 raises a `ValueError`
(`presentations must be at least 1`). To detect a jti replayed across calls,
keep one `dict` and pass it as `verify_presentation(fixture, jti_cache)`,
which presents the token once and does not read `presentations`.
