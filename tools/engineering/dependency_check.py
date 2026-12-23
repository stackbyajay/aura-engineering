#!/usr/bin/env python3
"""Enforceable dependency rules for AURA (Framework v1.1).

AST import graph over src/aura and tools/engineering. Rules:
- stdlib only (no third-party imports anywhere in the checked tree)
- no import cycles among aura modules
- layering: invariants/manifest/engine/llm/baseline/kernel_review are leaves
  or near-leaves and must not import cli/workload; invariants imports no
  aura module at all (pure); engine must not import llm/cli/workload;
  tools/engineering must not import aura (gate stays independent).
Exit 0 PASS, 1 violations, 2 ERROR.
"""
import argparse
import ast
import json
import sys
from pathlib import Path

FORBIDDEN = {
    "aura.invariants": {"aura.*"},
    "aura.manifest": {"aura.*"},
    "aura.confirmation_file": {"aura.*"},
    "aura.engine": {"aura.llm", "aura.cli", "aura.workload"},
    "aura.llm": {"aura.cli", "aura.workload", "aura.engine"},
    "aura.baseline": {"aura.cli", "aura.workload"},
    "aura.kernel_review": {"aura.cli", "aura.workload"},
    "aura.workload": {"aura.cli"},
}


def module_name(path, root):
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _const_str(node):
    """Constant-fold a string expression ('a'+'b', f-string of
    constants); None when not statically known."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _const_str(node.left), _const_str(node.right)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts = [_const_str(v) for v in node.values]
        if all(p is not None for p in parts):
            return "".join(parts)
    return None


def _dynamic_imports(tree):
    """Dependency detection must see dynamic imports, not only
    Import/ImportFrom: __import__, importlib.import_module (incl.
    getattr(importlib, 'import_module') and constant-folded names),
    and exec/eval of a constant string containing an import.
    A dynamic import whose module name is not statically known is
    itself a violation (undetectable dependency, fail closed).
    Returns (module_names, problems). exec/eval of non-constant
    code is NOT flagged here (mutation harness legitimately execs
    code under test); that residual is documented, not hidden."""
    mods, problems = set(), []

    def from_code(code):
        try:
            sub = ast.parse(code)
        except SyntaxError:
            if "import" in code:
                problems.append("exec/eval of unparseable code "
                                "mentioning import")
            return
        for node in ast.walk(sub):
            if isinstance(node, ast.Import):
                mods.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        sub_mods, sub_problems = _dynamic_imports(sub)
        mods.update(sub_mods)
        problems.extend(sub_problems)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else \
            func.attr if isinstance(func, ast.Attribute) else None
        if name is None and isinstance(func, ast.Call) and \
                isinstance(func.func, ast.Name) and \
                func.func.id == "getattr" and len(func.args) >= 2:
            name = _const_str(func.args[1])
        if name in ("__import__", "import_module"):
            target = _const_str(node.args[0])
            if target:
                mods.add(target)
            else:
                problems.append(
                    f"dynamic import {name}() with non-constant "
                    "module name cannot be dependency-checked")
        elif name in ("exec", "eval"):
            code = _const_str(node.args[0])
            if code is not None:
                from_code(code)
    return mods, problems

def imports_of(path):
    tree = ast.parse(path.read_text(), filename=str(path))
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:  # relative import inside aura package
                base = "aura"
                if node.module:
                    mods.add(f"{base}.{node.module}")
                else:  # from . import llm
                    mods.update(f"{base}.{a.name}"
                                for a in node.names)
            elif node.module:
                mods.add(node.module)
                for alias in node.names:
                    mods.add(f"{node.module}.{alias.name}")
        elif isinstance(node, ast.Attribute) and \
                isinstance(node.value, ast.Name) and \
                node.value.id == "aura":
            # import aura; aura.llm is a dependency on aura.llm
            mods.add(f"aura.{node.attr}")
    dyn_mods, problems = _dynamic_imports(tree)
    mods.update(dyn_mods)
    return mods, problems


def check(root):
    root = Path(root)
    files = sorted(root.glob("src/aura/**/*.py")) + \
        sorted(root.glob("tools/engineering/**/*.py"))
    if not files:
        return [("ERROR", f"no python files under {root}/src/aura or tools")]
    graph = {}
    violations = []
    stdlib = sys.stdlib_module_names
    for path in files:
        mod = module_name(path, root)
        try:
            imps, dyn_problems = imports_of(path)
            violations.extend(("DEP", f"{mod}: {pr}")
                              for pr in dyn_problems)
        except SyntaxError as e:
            violations.append(("ERROR", f"{path}: {e}"))
            continue
        internal = {i for i in imps if i == "aura" or i.startswith("aura.")}
        graph[mod] = internal
        for imp in sorted(imps):
            top = imp.split(".")[0]
            if top not in stdlib and top != "aura":
                violations.append(
                    ("DEP", f"{mod} imports non-stdlib {imp}"))
        if mod.startswith("tools.") and internal:
            violations.append(
                ("DEP", f"{mod} must not import aura (gate independence): "
                        f"{sorted(internal)}"))
        ruled = [r for r in FORBIDDEN
                 if mod == r or mod.startswith(r + ".")]
        for bad in {b for r in ruled for b in FORBIDDEN[r]}:
            if bad == "aura.*" and internal:
                violations.append(
                    ("DEP", f"{mod} must be pure, imports {sorted(internal)}"))
            elif bad in internal:
                violations.append(("DEP", f"{mod} must not import {bad}"))
    # cycle detection over internal graph
    state, stack = {}, []

    def visit(node):
        state[node] = 1
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            if state.get(nxt) == 1:
                cycle = stack[stack.index(nxt):] + [nxt]
                violations.append(("DEP", "import cycle: " + "->".join(cycle)))
            elif state.get(nxt, 0) == 0 and nxt in graph:
                visit(nxt)
        stack.pop()
        state[node] = 2

    for node in sorted(graph):
        if state.get(node, 0) == 0:
            visit(node)
    return violations


def main(argv=None):
    p = argparse.ArgumentParser(description="AURA dependency check v1.1")
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    violations = check(a.root)
    result = "PASS" if not violations else "FAIL"
    if a.json:
        print(json.dumps({"result": result, "violations": [
            {"code": c, "message": m} for c, m in violations]}, indent=2))
    else:
        print(f"dependency-check: {result}")
        for c, m in violations:
            print(f"  [{c}] {m}")
    if any(c == "ERROR" for c, _ in violations):
        return 2
    return 0 if not violations else 1


if __name__ == "__main__":
    sys.exit(main())
