#!/usr/bin/env python3
"""Tests that package.json declares every package the Node verifier imports.

The README has a reader run `npm install` at the root and then the verifier.
npm puts the packages that a dependency pulls in next to the dependency itself,
so an import of one of those works without package.json naming it, until the
dependency changes its own dependencies and the reader's install breaks.

Every .mjs, .js and .cjs file under verifiers/node/ (node_modules/ left out) is
read, not run. These give a module specifier, wherever they stand:

    import ... from "x"    import "x"    export ... from "x"
    import("x")            require("x")

Comments, strings, templates and regular expressions are told apart first, so
an import that is only written about does not count, and one inside a `${...}`
does. A file that cannot be split that way is an error, not a file without
imports. A specifier that is computed, and a `require` under another name, are
not seen.

A specifier that starts with `.` or `/` is a path, and one with the `node:`
prefix or the bare name of a Node.js built-in is a built-in. Each of the others
names a package, which has to be a key of `dependencies` in package.json. Which
version is declared is not compared.

The tests read files only: they need neither node nor an npm install.

Usage:
    python3 scripts/test_node_imports_declared.py
    python3 -m unittest discover -s scripts -p 'test_*.py'
"""
from __future__ import annotations

import json
import re
import tempfile
import unittest
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER_DIR = REPO_ROOT / "verifiers" / "node"
PACKAGE = REPO_ROOT / "package.json"
SUFFIXES = {".mjs", ".js", ".cjs"}
# The public names of `module.builtinModules` that Node.js resolves without the
# `node:` prefix. `test`, `sqlite` and `sea` are built-ins with the prefix only:
# without it they name packages.
BUILTINS = frozenset(
    """
    assert assert/strict async_hooks buffer child_process cluster console
    constants crypto dgram diagnostics_channel dns dns/promises domain events
    fs fs/promises http http2 https inspector inspector/promises module net os
    path path/posix path/win32 perf_hooks process punycode querystring readline
    readline/promises repl stream stream/consumers stream/promises stream/web
    string_decoder sys timers timers/promises tls trace_events tty url util
    util/types v8 vm wasi worker_threads zlib
    """.split()
)

SKIPPED = re.compile(r"\s+|//[^\n]*|/\*.*?\*/", re.DOTALL)
WORD = re.compile(r"[\w$#]+")
STRING = re.compile(r"\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)'", re.DOTALL)
REGEX = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/\w*")
# A stretch of template text, up to the closing backquote or the next `${`.
TEMPLATE_TEXT = re.compile(r"((?:[^`\\$]|\\.|\$(?!\{))*)(`|\$\{)", re.DOTALL)
PUNCTUATION = re.compile(r"\.\.\.|\+\+|--|.", re.DOTALL)
# After one of these words a `/` starts a regular expression; after any other
# word, which is a name or a number, it divides.
BEFORE_EXPRESSION = frozenset(
    "await case delete do else in instanceof new of return throw typeof void yield".split()
)
BEFORE_DIVISION = frozenset([")", "]", "}", "++", "--"])


class Token(NamedTuple):
    kind: str  # "word", "string", "punctuation" or "other"
    text: str  # for a string, what stands between its quotes


class Import(NamedTuple):
    package: str
    specifier: str
    file: str  # relative to the folder that was read


def tokens(source: str) -> list[Token]:
    """The tokens of JavaScript `source`, without its comments.

    A template without a `${` is a string. Of any other template only the
    tokens inside its `${...}` parts are given, each part followed by an
    "other" token. Raises ValueError where the source cannot be read.
    """
    found: list[Token] = []
    open_braces: list[str] = []  # "{" or "${", innermost last
    position = source.find("\n") if source.startswith("#!") else 0
    if position < 0:
        return found

    def unreadable(what: str) -> ValueError:
        return ValueError(f"line {source.count(chr(10), 0, position) + 1}: {what}")

    while position < len(source):
        skipped = SKIPPED.match(source, position)
        if skipped:
            position = skipped.end()
            continue
        character = source[position]
        last = found[-1] if found else Token("punctuation", "")
        closes_part = character == "}" and open_braces[-1:] == ["${"]
        if character == "`" or closes_part:
            match = TEMPLATE_TEXT.match(source, position + 1)
            if not match:
                raise unreadable("a template that does not end")
            if closes_part:
                open_braces.pop()
                found.append(Token("other", "}"))
            if match.group(2) == "${":
                open_braces.append("${")
                found.append(Token("punctuation", "${"))
            elif not closes_part:
                found.append(Token("string", match.group(1)))
        elif character in "\"'":
            match = STRING.match(source, position)
            if not match:
                raise unreadable("a string that does not end")
            found.append(Token("string", match.group(1) or match.group(2) or ""))
        elif character == "/" and (
            last.text not in BEFORE_DIVISION if last.kind == "punctuation"
            else last.kind == "word" and last.text in BEFORE_EXPRESSION
        ):
            match = REGEX.match(source, position)
            if not match:
                raise unreadable("a regular expression that does not end")
            found.append(Token("other", match.group()))
        elif match := WORD.match(source, position):
            found.append(Token("word", match.group()))
        else:
            match = PUNCTUATION.match(source, position)
            found.append(Token("punctuation", match.group()))
            if character == "{":
                open_braces.append("{")
            elif character == "}":
                if not open_braces:
                    raise unreadable("a } that closes nothing")
                open_braces.pop()
        position = match.end()
    if open_braces:
        raise unreadable(f"the end of the file inside a {open_braces[-1]}")
    return found


def module_specifiers(source: str) -> set[str]:
    """Every module specifier that `source` writes as a string literal."""
    found = set()
    # The padding lets the look at the tokens ahead run past the last one.
    read = tokens(source) + [Token("other", "")] * 3
    for index, token in enumerate(read[:-3]):
        if token.kind != "word" or token.text not in {"import", "export", "require"}:
            continue
        if index and read[index - 1] == Token("punctuation", "."):
            continue  # a property that happens to have the name
        following, second, third = read[index + 1 : index + 4]
        if following == Token("punctuation", "("):
            # `import("x" + y)` is computed; `import("x", options)` is not.
            if token.text != "export" and second.kind == "string" and third.text in {")", ","}:
                found.add(second.text)
        elif token.text == "import" and following.kind == "string":
            found.add(following.text)
        elif token.text == "import" or (token.text == "export" and following.text in {"*", "{"}):
            # The names between the keyword and `from "x"`. A name can be `from`
            # or a string, so only the two together end the clause.
            for here, after in zip(read[index + 1 :], read[index + 2 :]):
                if here == Token("word", "from") and after.kind == "string":
                    found.add(after.text)
                    break
                if here.kind == "other" or (here.kind == "punctuation" and here.text not in "{},*"):
                    break
    return found


def package_name(specifier: str) -> str | None:
    """The package `specifier` names, or None for a path or a built-in."""
    if specifier.startswith((".", "/", "node:")) or specifier in BUILTINS:
        return None
    return "/".join(specifier.split("/")[: 2 if specifier.startswith("@") else 1])


def third_party_imports(folder: Path) -> list[Import]:
    """Every import of a package in the JavaScript files under `folder`."""
    found = []
    for path in sorted(folder.rglob("*")):
        relative = path.relative_to(folder)
        if path.suffix not in SUFFIXES or "node_modules" in relative.parts or not path.is_file():
            continue
        try:
            specifiers = module_specifiers(path.read_text(encoding="utf-8"))
        except ValueError as error:
            raise ValueError(f"cannot read {relative.as_posix()}: {error}") from error
        for specifier in sorted(specifiers):
            package = package_name(specifier)
            if package is not None:
                found.append(Import(package, specifier, relative.as_posix()))
    return found


def undeclared(folder: Path, declared: Iterable[str]) -> list[str]:
    """A line for every import under `folder` of a package not in `declared`.

    Each line starts with the name of the package. An empty list says that
    every imported package is declared.
    """
    declared = set(declared)
    return [
        f'{item.package}: imported by {item.file} as "{item.specifier}"'
        for item in third_party_imports(folder)
        if item.package not in declared
    ]


class ReadingTest(unittest.TestCase):
    """The reading of specifiers, on source made here."""

    def test_every_form_of_import_is_found(self) -> None:
        for source, expected in {
            'import one from "a";': {"a"},
            "import * as all from 'a'": {"a"},
            'import one, { two as three, "a-b" as four } from "a";': {"a"},
            'import {\n  one, // from "c"\n  two,\n} from "a";': {"a"},
            'import{one}from"a";import"b"': {"a", "b"},
            'import from from "a"; import { from } from "b";': {"a", "b"},
            'import data from "a/data.json" with { type: "json" };': {"a/data.json"},
            'import "a";': {"a"},
            'export * from "a"; export * as all from "b"; export { one } from "c";': {"a", "b", "c"},
            'const one = await import("a");': {"a"},
            'import(\n  /* why */ "a",\n  { with: { type: "json" } },\n);': {"a"},
            "import(`a`)": {"a"},
            'const { one } = require("a"), all = [...require("b")];': {"a", "b"},
            'if (x) { try { require("a"); } catch {} }': {"a"},
            '`text ${await import("a")} text ${`${require("b")}`} text`': {"a", "b"},
            '#!/usr/bin/env node\nimport "a";': {"a"},
        }.items():
            with self.subTest(source=source):
                self.assertEqual(module_specifiers(source), expected)

    def test_what_is_not_an_import_is_left_out(self) -> None:
        for source in (
            '// import "a";\n/* require("a")\n import "a" */',
            "const text = 'import \"a\"; it\\'s require(\"a\")';",
            'const text = `import "a"; \\${require("a")} $ {require("a")}`;',
            'const pattern = /require("a")[/"]/g;',
            'loader.require("a"); loader.import("a");',
            'import(name); require("a" + name); import(`a${name}`);',
            'import.meta.url; const from = "a";',
            'export const from = "a"; export default "a"; export { from }; f("a");',
            "#!/usr/bin/env node",
        ):
            with self.subTest(source=source):
                self.assertEqual(module_specifiers(source), set())

    def test_an_import_after_a_slash_or_a_quote_is_found(self) -> None:
        for before in (
            "const half = (a + b) / 2, third = a[0] / 3, c = d / e;",
            "const quotes = [/[\"'`/]/, /\\/\\//g];",
            "const f = (s) => { return /\"/.test(s); };",
            "const url = 'http://example.invalid/*';",
            "const text = `${{ a: `}` }.a} // ' \"`;",
        ):
            with self.subTest(before=before):
                self.assertEqual(module_specifiers(before + ' import("a");'), {"a"})

    def test_source_that_cannot_be_read_is_an_error(self) -> None:
        for source in ('"open\n', "`open", "`${open", "x = /open\n", "{", "}"):
            with self.subTest(source=source), self.assertRaises(ValueError):
                module_specifiers(source)

    def test_package_names(self) -> None:
        for specifier, expected in {
            "plain": "plain",
            "plain/sub/path.js": "plain",
            "@scope/name": "@scope/name",
            "@scope/name/sub.js": "@scope/name",
            "./local.mjs": None,
            "../local.mjs": None,
            "/absolute.mjs": None,
            "node:fs": None,
            "node:test": None,
            "fs": None,
            "fs/promises": None,
            "crypto": None,
            # Not built-ins: one needs the prefix, one only starts like one.
            "test": "test",
            "fs-extra": "fs-extra",
        }.items():
            with self.subTest(specifier=specifier):
                self.assertEqual(package_name(specifier), expected)


class UndeclaredTest(unittest.TestCase):
    """The collecting and the judging together, on a folder made here."""

    def test_undeclared_packages_are_reported_with_their_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name, source in {
                "main.mjs": 'import "node:fs";\nimport "./lib/part.cjs";\n'
                'import { one } from "made-up";\nimport "@declared/package/sub.js";\n',
                "lib/part.cjs": 'const two = require("@made-up/scoped/sub.js");\nrequire("path");\n',
                "lib/more.js": 'export * from "declared";\nawait import("made-up/sub.js");\n',
                "node_modules/other/index.js": 'import "not-read";\n',
                "notes.txt": 'import "not-read";\n',
            }.items():
                (folder / name).parent.mkdir(parents=True, exist_ok=True)
                (folder / name).write_text(source, encoding="utf-8")
            self.assertEqual(
                undeclared(folder, ["declared", "@declared/package"]),
                [
                    'made-up: imported by lib/more.js as "made-up/sub.js"',
                    '@made-up/scoped: imported by lib/part.cjs as "@made-up/scoped/sub.js"',
                    'made-up: imported by main.mjs as "made-up"',
                ],
            )


class NodeImportsDeclaredTest(unittest.TestCase):
    """The verifier and the package.json of the repository."""

    def test_package_json_declares_every_import(self) -> None:
        package = json.loads(PACKAGE.read_text(encoding="utf-8"))
        found = undeclared(VERIFIER_DIR, package.get("dependencies", {}))
        self.assertEqual(
            found,
            [],
            "verifiers/node/ imports packages that `dependencies` in package.json does not declare:\n  "
            + "\n  ".join(found),
        )

    def test_the_comparison_is_not_empty(self) -> None:
        imports = third_party_imports(VERIFIER_DIR)
        self.assertTrue(imports, "no third-party import was found under verifiers/node/")
        # With nothing declared, every one of those imports is reported.
        found = undeclared(VERIFIER_DIR, [])
        self.assertEqual([line.split(":", 1)[0] for line in found], [item.package for item in imports])


if __name__ == "__main__":
    unittest.main()
