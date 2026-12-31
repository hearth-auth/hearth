#!/usr/bin/env python3
"""Type-check the code samples of the guides against the SDKs of this repository.

Usage:
    python3 scripts/check-doc-samples.py [--lang go|python|typescript] [PAGE...]

Cuts every Go, Python and TypeScript block out of docs/guides and the SDK
READMEs and gives it to the compiler of its language. A sample is a fragment:
it may use names that it does not declare (`client`, `ctx`) and packages that
are not installed here. It may not have a syntax error, name a function that
the SDK does not have, or pass it the wrong arguments.

Needs: `npm ci` in sdks/typescript, `uv` and `go`.
"""

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALL_PAGES = sorted(
    p
    for p in [*(ROOT / "docs/guides").rglob("*.md*"), *(ROOT / "sdks").glob("*/README.md")]
    if not p.name.startswith("_")
)
LANGUAGES = {
    "go": "go",
    "golang": "go",
    "py": "python",
    "python": "python",
    "ts": "typescript",
    "tsx": "typescript",
    "typescript": "typescript",
}


pages = ALL_PAGES


def samples(language):
    """Yield (page, line of the first code line, code) for each block."""
    for page in pages:
        lines = page.read_text().splitlines()
        at = 0
        while at < len(lines):
            fence = re.match(r"(\s*)(```|~~~)(\w+)", lines[at])
            at += 1
            if not fence:
                continue
            start, indent = at, len(fence[1])
            while at < len(lines) and lines[at].strip() != fence[2]:
                at += 1
            if LANGUAGES.get(fence[3].lower()) == language:
                code = [l[indent:] if not l[:indent].strip() else l for l in lines[start:at]]
                # `{ ... }` stands for code that the page leaves out.
                yield os.path.relpath(page, ROOT), start + 1, "\n".join(code).replace("{ ... }", "{}")
            at += 1


def run(command, cwd, **env):
    done = subprocess.run(
        command, cwd=cwd, env={**os.environ, **env}, capture_output=True, text=True, check=False
    )
    return done.stdout + done.stderr


# ── Go ───────────────────────────────────────────────────────────────────────

GO_NAMES = """package sample

import (
	"context"

	"github.com/hearth-auth/hearth/sdks/go/v6/hearth"
)

var (
	ctx          context.Context
	client       *hearth.Client
	admin        *hearth.AdminClient
	accessToken  string
	refreshToken string
)
"""
GO_ALLOWED = re.compile(
    r"undefined: \w+$|declared and not used|imported and not used|redeclared|other declaration"
    r"|too many return values|have \(|want \(|is not used$"
    r"|missing type in composite literal|missing return|no new variables"
)

# An import of a package outside the standard library: its path has a dot first.
GO_IMPORT = re.compile(r'(?:import )?\s*(?:\w+ )?"([\w-]+\.[^"]+)"$')


def go_file(code, modules):
    """Return the sample as a Go file, and for each of its lines the sample's line."""
    lines = [
        "" if (found := GO_IMPORT.match(line)) and not found[1].startswith(modules) else line
        for line in code.splitlines()
    ]
    if re.search(r"^package ", code, re.M):
        return lines, list(range(len(lines)))
    top, body, depth, block = [], [], 0, None
    for at, line in enumerate(lines):
        if not depth:
            block = top if re.match(r"(import|func|type|const|var)\b", line) else body
        block.append(at)
        if block is top:
            code_only = re.sub(r'"(\\.|[^"\\])*"|//.*', "", line)
            depth += sum(code_only.count(c) for c in "({[") - sum(code_only.count(c) for c in ")}]")
    # An import comes before every other declaration.
    top = [None, *top, None, *body, None]
    text = [lines[n] if n is not None else "" for n in top]
    text[0], text[len(text) - len(body) - 2], text[-1] = "package sample", "func sample() {", "}"
    return text, top


def check_go():
    module = ROOT / "sdks/go"
    required = re.findall(r"^\s*(?:require )?(\S+\.\S+/\S+) v", (module / "go.mod").read_text(), re.M)
    modules = ("github.com/hearth-auth/hearth/sdks/go/v6", *required)
    with tempfile.TemporaryDirectory() as tmp:
        overlay, origin = {}, {}
        for number, (page, line, code) in enumerate(samples("go")):
            for at, text in enumerate(code.splitlines()):
                found = GO_IMPORT.match(text)
                if found and "hearth-auth/hearth" in found[1] and not (
                    found[1].startswith(modules[0]) and (module / found[1][len(modules[0]) + 1 :]).is_dir()
                ):
                    yield page, line + at, f"no such package: {found[1]}"
                    code = code.replace(text, "")
            text, lines = go_file(code, modules)
            package = module / f"docsample{number}"
            source = Path(tmp, f"{number}.go")
            source.write_text("\n".join(text) + "\n")
            names = Path(tmp, "names.go")
            names.write_text(GO_NAMES)
            overlay[str(package / "sample.go")] = str(source)
            if text[0] == "package sample":
                overlay[str(package / "names.go")] = str(names)
            origin[str(number)] = (page, line, lines)
        listing = Path(tmp, "overlay.json")
        listing.write_text(json.dumps({"Replace": overlay}))
        output = run(
            ["go", "build", f"-overlay={listing}", "-gcflags=-e"]
            + [f"./docsample{number}" for number in origin],
            module,
        )
        for message in output.splitlines():
            found = re.match(r".*?(\d+)(?:/sample)?\.go:(\d+):\d+: (.*)", message)
            if found:
                page, line, lines = origin[found[1]]
                if not GO_ALLOWED.search(found[3]):
                    yield page, line + (lines[int(found[2]) - 1] or 0), found[3]
            elif message and not re.match(r"#|go: downloading|\s|.*names\.go", message):
                yield "go", 0, message


# ── Python ───────────────────────────────────────────────────────────────────


PYTHON_NAMES = {
    "admin": "hearth.AdminClient",
    "client": "hearth.HearthClient",
}


def python_file(code, sdk):
    """Return the sample's lines, how many lines come before them, and its wrong imports."""
    tree = compile(code, "sample", "exec", ast.PyCF_ONLY_AST | ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
    loose = [n for n in tree.body if not isinstance(n, (ast.Import, ast.ImportFrom))]
    waits = any(
        isinstance(n, (ast.Await, ast.AsyncWith, ast.AsyncFor))
        for top in loose
        if not isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        for n in ast.walk(top)
    )
    # A sample of one module of an app imports the app's other modules.
    lines = [re.sub(r"^from \.(\w*)", r"from the_app.\1", l).replace(". import", " import") for l in code.splitlines()]
    names = list(ast.walk(tree))
    own = {n.id for n in names if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    own |= {n.arg for n in names if isinstance(n, ast.arg)}
    own |= {n.asname or n.name for n in names if isinstance(n, ast.alias)}
    first = "; ".join(["import hearth"] + [f"{n}: {t}" for n, t in PYTHON_NAMES.items() if n not in own])
    wrong = []
    for node in names:
        modules = [a.name for a in node.names] if isinstance(node, ast.Import) else []
        if isinstance(node, ast.ImportFrom) and not node.level:
            modules = [node.module]
        for module in modules:
            path = sdk / "src" / module.replace(".", "/")
            if module.split(".")[0] == "hearth" and not (path.is_dir() or path.with_suffix(".py").is_file()):
                wrong.append((node.lineno, module))
    if not waits:
        return [first, *lines], 1, wrong
    return [first, "async def sample() -> None:", *("    " + l if l else l for l in lines)], 2, wrong


def check_python():
    sdk = ROOT / "sdks/python"
    with tempfile.TemporaryDirectory() as tmp:
        origin = {}
        for number, (page, line, code) in enumerate(samples("python")):
            try:
                text, added, wrong = python_file(code, sdk)
            except SyntaxError as error:
                yield page, line + (error.lineno or 1) - 1, f"syntax: {error.msg}"
                continue
            for at, module in wrong:
                yield page, line + at - 1, f"no such module: {module}"
            Path(tmp, f"sample{number}.py").write_text("\n".join(text) + "\n")
            origin[f"sample{number}.py"] = (page, line, added)
        output = run(
            ["uv", "run", "--locked", "--extra", "dev", "mypy"]
            + ["--ignore-missing-imports", "--check-untyped-defs", "--no-error-summary"]
            + ["--disable-error-code=name-defined", "--disable-error-code=import-untyped"]
            + ["--disable-error-code=assignment", "--disable-error-code=has-type"]
            # `Admin = require_permission(...)` is a type only when the program runs.
            + ["--disable-error-code=valid-type"]
            # The reference in the Python README lists signatures with `...` as the body.
            + ["--disable-error-code=empty-body"]
            + ["--scripts-are-modules", "--follow-imports=silent", f"--cache-dir={tmp}/cache"]
            + [f"{tmp}/{name}" for name in origin],
            sdk,
            MYPYPATH=str(sdk / "src"),
        )
        for message in output.splitlines():
            found = re.match(r"(?:.*/)?(sample\d+\.py):(\d+): error: (.*)", message)
            if found and not re.match(r"\w+\? has no attribute", found[3]):
                page, line, added = origin[found[1]]
                yield page, line + int(found[2]) - 1 - added, found[3]
            elif "error:" in message and not found:
                yield "python", 0, message


# ── TypeScript ───────────────────────────────────────────────────────────────

TS_ALLOWED = {
    "TS1108",  # a `return` outside a function
    "TS2304",  # a name that the sample does not declare
    "TS2307",  # a package that is not installed here
    "TS2580",  # `process`, from the types of Node
    "TS2591",
    "TS2552",  # the same, with a suggestion
    "TS2503",
    "TS7006",  # a parameter without a type, of a package that is not installed
    "TS7016",
    "TS7031",
    "TS2451",  # two ways to do the same thing in one sample
    "TS18004",
}

TS_NAMES = {
    "admin": 'import("@hearth-auth/sdk").AdminClient',
    "auth": 'ReturnType<typeof import("@hearth-auth/sdk").createHearthAuth>',
    "client": 'import("@hearth-auth/sdk").HearthClient',
    # The guides use this name for both the facade and the client.
    "hearth": 'ReturnType<typeof import("@hearth-auth/sdk").createHearth>'
    ' & import("@hearth-auth/sdk").HearthClient',
}


def check_typescript():
    sdk = ROOT / "sdks/typescript"
    work = Path(tempfile.mkdtemp(prefix=".doc-samples-", dir=sdk))
    try:
        origin = {}
        for number, (page, line, code) in enumerate(samples("typescript")):
            name = f"sample{number}.tsx"
            (work / name).write_text(code + "\nexport {};\n")
            origin[name] = (page, line)
        paths = {
            "@hearth-auth/sdk": ["../src/index.ts"],
            "@hearth-auth/sdk/react": ["../src/react.tsx"],
            "@hearth-auth/sdk/nextjs": ["../src/nextjs/index.ts"],
            "@hearth-auth/sdk/nextjs/edge": ["../src/nextjs/edge.ts"],
        }
        config = {
            "extends": "../tsconfig.json",
            "compilerOptions": {"noEmit": True, "paths": paths},
            "include": ["*.tsx"],
            "exclude": [],
        }
        (work / "tsconfig.json").write_text(json.dumps(config))
        # A syntax error keeps tsc from checking the types of every file, so
        # the samples that have one are reported and taken out first. Then the
        # samples that use a client without making one get one.
        for _ in range(3):
            broken, missing = set(), set()
            output = run(["npx", "--no-install", "tsc", "-p", str(work), "--pretty", "false"], sdk)
            for message in output.splitlines():
                found = re.match(r"(?:.*/)?(sample\d+\.tsx)\((\d+),\d+\): error (TS\d+): (.*)", message)
                if found:
                    page, line = origin[found[1]]
                    name = re.match(r"Cannot find (?:name|module) '([^']+)'", found[4])
                    if name and found[3] in ("TS2304", "TS2552") and name[1] in TS_NAMES:
                        missing.add((found[1], name[1]))
                    if name and name[1].startswith("@hearth"):
                        yield page, line + int(found[2]) - 1, f"no such package: {name[1]}"
                    if re.fullmatch(r"TS1\d{3}", found[3]) and found[3] not in TS_ALLOWED:
                        broken.add(found[1])
                    if found[3] not in TS_ALLOWED:
                        yield page, line + int(found[2]) - 1, f"{found[3]}: {found[4]}"
                elif "error" in message:
                    yield "typescript", 0, message
            for name in broken:
                (work / name).unlink()
            for file, name in missing:
                with (work / file).open("a") as sample:
                    sample.write(f"declare const {name}: {TS_NAMES[name]};\n")
            if not broken and not missing:
                break
    finally:
        shutil.rmtree(work)


CHECKS = {"go": check_go, "python": check_python, "typescript": check_typescript}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lang", choices=CHECKS, action="append")
    parser.add_argument("pages", nargs="*", type=Path)
    options = parser.parse_args()
    global pages
    pages = options.pages or ALL_PAGES
    wrong = 0
    for language in options.lang or CHECKS:
        count = sum(1 for _ in samples(language))
        problems = sorted(set(CHECKS[language]()))
        for page, line, text in problems:
            print(f"{page}:{line}: {text}")
        print(f"{language}: {count} samples, {len(problems)} problems")
        wrong += len(problems) + (not options.pages and count < 40)
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
