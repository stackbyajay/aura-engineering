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
                mods.add(f"{base}.{node.module}" if node.module else base)
            elif node.module:
                mods.add(node.module)
                for alias in node.names:
                    mods.add(f"{node.module}.{alias.name}")
    return mods


def check(root):
    root = Path(root)
    files = sorted(root.glob("src/aura/*.py")) + \
        sorted(root.glob("tools/engineering/*.py"))
    if not files:
        return [("ERROR", f"no python files under {root}/src/aura or tools")]
    graph = {}
    violations = []
    stdlib = sys.stdlib_module_names
    for path in files:
        mod = module_name(path, root)
        try:
            imps = imports_of(path)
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
        for bad in FORBIDDEN.get(mod, set()):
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
