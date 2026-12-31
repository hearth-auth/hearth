"""The API reference in README.md is written from the source.

Write it again after a change of the public API:
``python tests/test_readme_reference.py``
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
README = ROOT / "README.md"
START, END = "<!-- api-reference:start -->\n", "<!-- api-reference:end -->"
SECTIONS = [
    ("HearthClient", "client", ["HearthClient"]),
    ("AdminClient", "admin", ["AdminClient"]),
    ("Claims, keys and PKCE", "claims", ["Claims"]),
    ("", "jwks", ["JwksCache"]),
    ("", "pkce", ["PkcePair", "generate_pkce_pair"]),
    (
        "ASGI and WSGI middleware (`hearth.middleware`)",
        "middleware",
        ["RequirePermissionMiddleware", "WsgiPermissionMiddleware"],
    ),
    (
        "FastAPI (`hearth.fastapi`)",
        "fastapi",
        ["HearthFastAPIDep", "VerifiedClaims", "require_permission", "HearthSettings"],
    ),
    (
        "Django (`hearth.django`)",
        "django",
        ["HearthDjangoMiddleware", "require_permission"],
    ),
    ("Errors", "errors", None),
    ("Requests and answers", "types", None),
]


def _function(node: ast.FunctionDef, indent: str = "") -> list[str]:
    """The signature of *node*, below the first sentence of its docstring."""
    summary = (ast.get_docstring(node) or "").split("\n\n")[0].replace("\n", " ")
    returns = f" -> {ast.unparse(node.returns)}" if node.returns else ""
    line = f"def {node.name}({ast.unparse(node.args)}){returns}: ..."
    decorators = [f"@{ast.unparse(d)}" for d in node.decorator_list]
    summary = re.sub(r":\w+:`~?(?:\w+\.)*(\w+)`", r"``\1``", summary)
    comment = [f"# {summary}"] if summary else []
    return [indent + text for text in (*comment, *decorators, line)]


def _class(node: ast.ClassDef) -> list[str]:
    bases = ", ".join(map(ast.unparse, node.bases))
    lines = [f"class {node.name}({bases}):" if bases else f"class {node.name}:"]
    for item in node.body:
        if isinstance(item, ast.AnnAssign):
            lines.append("    " + ast.unparse(item))
        elif isinstance(item, ast.FunctionDef) and (
            item.name == "__init__" or not item.name.startswith("_")
        ):
            lines += _function(item, "    ")
    return lines if len(lines) > 1 else [f"{lines[0]} ..."]


def _public(module: str) -> dict[str, list[str]]:
    """The public classes and functions of *module*, in the order of the source."""
    found = {}
    tree = ast.parse((ROOT / "src/hearth" / f"{module}.py").read_text("utf-8"))
    # `hearth.fastapi` defines its settings inside a `try`.
    body = [n for top in tree.body for n in getattr(top, "body", []) + [top]]
    for node in body:
        if getattr(node, "name", "_").startswith("_") or node.name in found:
            continue
        if isinstance(node, ast.ClassDef):
            found[node.name] = _class(node)
        elif isinstance(node, ast.FunctionDef) and node in tree.body:
            found[node.name] = _function(node)
    return found


def reference() -> str:
    out: list[str] = []
    for title, module, names in SECTIONS:
        public = _public(module)
        # Without a list of names: the classes, not the helper functions.
        names = names or [n for n in public if public[n][0].startswith("class ")]
        entries = ["\n".join(public[name]) for name in names]
        if title:
            out.append(f"### {title}")
        out.append("```python\n" + "\n\n".join(entries) + "\n```")
    return "\n\n".join(out) + "\n"


def _parts() -> tuple[str, str, str]:
    before, rest = README.read_text("utf-8").split(START)
    current, after = rest.split(END)
    return before, current, after


def test_the_readme_reference_matches_the_source():
    assert _parts()[1] == reference(), f"run: python {Path(__file__).name}"


def test_the_reference_names_the_whole_public_api():
    import hearth

    text = reference()
    missing = [
        name
        for name in hearth.__all__
        if f"class {name}" not in text and f"def {name}(" not in text
    ]
    assert missing == ["AccessTokenAuthorizationMode"]  # a Literal, not a class


if __name__ == "__main__":
    before, _, after = _parts()
    README.write_text(before + START + reference() + END + after, "utf-8")
