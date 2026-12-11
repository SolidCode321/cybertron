"""Generate the function-index skeleton for the CyberTron report.

Walks console/app, agent/cybertron_agent, ml/cybertron_ml (Python, via ast) and the key
frontend modules (JS/JSX, via regex on top-level function declarations / exports) and writes
a JSON list of {module, name, kind, signature, doc} to stdout. The report's hand-written
explanations live in function_notes.json; build_index.py merges both.
"""
import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PY_DIRS = ["console/app", "agent/cybertron_agent", "ml/cybertron_ml"]
JS_FILES = sorted((ROOT / "frontend/src").rglob("*.js")) + sorted((ROOT / "frontend/src").rglob("*.jsx"))


def sig(node: ast.AST) -> str:
    a = node.args
    parts = []
    pos = a.posonlyargs + a.args
    defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
    for arg, d in zip(pos, defaults):
        if arg.arg in ("self", "cls"):
            continue
        parts.append(arg.arg + ("=" + ast.unparse(d) if d is not None else ""))
    if a.vararg:
        parts.append("*" + a.vararg.arg)
    elif a.kwonlyargs:
        parts.append("*")
    for arg, d in zip(a.kwonlyargs, a.kw_defaults):
        parts.append(arg.arg + ("=" + ast.unparse(d) if d is not None else ""))
    if a.kwarg:
        parts.append("**" + a.kwarg.arg)
    s = ", ".join(parts)
    if len(s) > 90:
        s = s[:87] + "..."
    return f"({s})"


def first_line(doc):
    if not doc:
        return ""
    return " ".join(doc.strip().split("\n\n")[0].split())


out = []
for d in PY_DIRS:
    for f in sorted((ROOT / d).rglob("*.py")):
        mod = str(f.relative_to(ROOT))
        tree = ast.parse(f.read_text())
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append(dict(module=mod, name=node.name, kind="function", signature=sig(node), doc=first_line(ast.get_docstring(node))))
            elif isinstance(node, ast.ClassDef):
                out.append(dict(module=mod, name=node.name, kind="class", signature="", doc=first_line(ast.get_docstring(node))))
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        out.append(dict(module=mod, name=f"{node.name}.{sub.name}", kind="method", signature=sig(sub), doc=first_line(ast.get_docstring(sub))))

JS_RE = re.compile(r"^(export\s+)?(default\s+)?(async\s+)?function\s+([A-Za-z0-9_]+)\s*\(((?:[^()]|\([^()]*\))*)\)", re.M)
CONST_RE = re.compile(r"^export\s+const\s+([A-Za-z0-9_]+)\s*=", re.M)
for f in JS_FILES:
    mod = str(f.relative_to(ROOT))
    text = f.read_text()
    for m in JS_RE.finditer(text):
        args = " ".join(m.group(5).split())
        if len(args) > 80:
            args = args[:77] + "..."
        out.append(dict(module=mod, name=m.group(4), kind="export" if m.group(1) else "function", signature=f"({args})", doc=""))
    for m in CONST_RE.finditer(text):
        out.append(dict(module=mod, name=m.group(1), kind="export const", signature="", doc=""))

json.dump(out, sys.stdout, indent=1)
print(f"\n{len(out)} entries", file=sys.stderr)
