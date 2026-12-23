#!/usr/bin/env python3
"""Mutation check (Framework v1.1): prove the invariant/gate tests bite.

Each mutation is applied to a temp copy of the target module; a probe that
passes on the original must FAIL on the mutant (mutant killed). A surviving
mutant means the corresponding check is untested theatre. Exit 0 all
killed, 1 survivor/probe error, 2 setup error.
"""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

INV_PROBE_HEAD = "from invariants import InvariantMachine, InvariantError, new_state\n"

MUTATIONS = [
    {"id": "M1-I01-self-approval", "file": "src/aura/invariants.py",
     "old": 'if verifier == t["assignee"]:',
     "new": 'if verifier != t["assignee"] and False:',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=10)); m.register_agent("eng1",role="verifier")
m.submit("a", "eng"); m.claim("a", "eng1", "eng")
m.complete("a", "eng1", {"x": 1}, evidence=[{"result": "PASS"}])
try:
    m.verify("a", "eng1", True); raise SystemExit("self-approval allowed")
except InvariantError:
    pass
"""},
    {"id": "M2-I10-mock-as-real", "file": "src/aura/invariants.py",
     "old": 'e.get("dependency_mode") == "real" for e in t["evidence"]',
     "new": 'e.get("dependency_mode") != "real" for e in t["evidence"]',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=10)); m.register_agent("ver1",role="verifier")
m.submit("a", "eng", requires_real=True); m.claim("a", "eng1", "eng")
m.complete("a", "eng1", {"x": 1},
           evidence=[{"result": "PASS", "dependency_mode": "mock"}])
try:
    m.verify("a", "ver1", True); raise SystemExit("mock satisfied real")
except InvariantError:
    pass
"""},
    {"id": "M3-I07-budget", "file": "src/aura/invariants.py",
     "old": 'if self.state["budget_used"] + amount > self.state["budget_limit"]:',
     "new": 'if self.state["budget_used"] + amount < self.state["budget_limit"]:',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=5))
try:
    m.spend(6); raise SystemExit("overspend allowed")
except InvariantError:
    pass
"""},
    {"id": "M4-I03-dependency", "file": "src/aura/invariants.py",
     "old": 'if dep is None or dep["status"] != "verified":',
     "new": 'if dep is None or dep["status"] == "verified":',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=10))
m.submit("a", "eng"); m.submit("b", "eng", deps=["a"])
try:
    m.claim("b", "eng1", "eng"); raise SystemExit("unverified dep allowed")
except InvariantError:
    pass
"""},
    {"id": "M5-I04-lease-expiry", "file": "src/aura/invariants.py",
     "old": 'if t["lease_expires"] is not None and t["lease_expires"] < self.clock():',
     "new": 'if t["lease_expires"] is not None and t["lease_expires"] > self.clock():',
     "probe": INV_PROBE_HEAD + """
now = [1000.0]
m = InvariantMachine(new_state(budget_limit=10), clock=lambda: now[0])
m.submit("a", "eng"); m.claim("a", "eng1", "eng", lease_seconds=10)
now[0] = 2000.0
try:
    m.complete("a", "eng1", {"x": 1}); raise SystemExit("expired lease completed")
except InvariantError:
    pass
"""},
    {"id": "M6-I08-idempotency", "file": "src/aura/invariants.py",
     "old": 'if seen["payload_hash"] != _hash(payload):',
     "new": 'if seen["payload_hash"] == _hash(payload):',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=10))
m.submit("a", "eng", idempotency_key="k1")
try:
    m.submit("b", "eng", idempotency_key="k1")
    raise SystemExit("key reuse with other payload allowed")
except InvariantError:
    pass
"""},
    {"id": "M7-F08-gate-self-approval", "file": "tools/engineering/quality_gate.py",
     "old": "if isinstance(who,str) and who.strip() and who.strip().lower() in aliases:",
     "new": "if isinstance(who,str) and who.strip() and who.strip().lower() not in aliases:",
     "probe": """
from quality_gate import validate
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "review_required": True,
     "review": {"status": "COMPLETED", "reviewer": "chatgpt", "commit": "c1"},
     "approvals": {"verifier": "muse", "approver": "ajay"},
     "claims": [{"id": "C1", "status": "NOT_TESTED", "evidence_ids": []}], "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "F08" in codes, f"self-approval not flagged: {codes}"
m["approvals"]["verifier"] = "ci"
codes = {c for c, _ in validate(m)}
assert "F08" not in codes, f"clean approval flagged: {codes}"
"""},
    {"id": "M8-F18-gate-mock-real", "file": "tools/engineering/quality_gate.py",
     "old": 'if "real" not in modes:',
     "new": 'if "real" in modes:',
     "probe": """
from quality_gate import validate
m = {"commit": "c1", "verdict": "CONDITIONAL GO", "implementer": "muse",
     "claims": [{"id": "C1", "status": "PASS", "evidence_ids": ["E1"],
                 "requires_real": True}],
     "evidence": [{"id": "E1", "commit": "c1", "result": "PASS",
                   "exit_code": 0, "dependency_mode": "mock"}],
     "findings": [], "metrics": {}, "execution": {},
     "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "F18" in codes, f"mock-as-real not flagged: {codes}"
"""},
]


def run_probe(module_name, source, probe, tmp):
    mod = Path(tmp) / f"{module_name}.py"
    mod.write_text(source)
    script = Path(tmp) / "probe.py"
    script.write_text(probe)
    r = subprocess.run([sys.executable, str(script)], cwd=tmp,
                       capture_output=True, text=True, timeout=30)
    return r.returncode, (r.stdout + r.stderr).strip()[-300:]


def run(root=ROOT):
    results = []
    for mut in MUTATIONS:
        src_path = Path(root) / mut["file"]
        source = src_path.read_text()
        if source.count(mut["old"]) != 1:
            results.append({**{k: mut[k] for k in ("id", "file")},
                            "status": "ERROR",
                            "detail": f"anchor occurs {source.count(mut['old'])}x"})
            continue
        module = src_path.stem
        with tempfile.TemporaryDirectory() as tmp:
            code, out = run_probe(module, source, mut["probe"], tmp)
        if code != 0:
            results.append({**{k: mut[k] for k in ("id", "file")},
                            "status": "ERROR",
                            "detail": f"probe fails on original: {out}"})
            continue
        mutant = source.replace(mut["old"], mut["new"])
        with tempfile.TemporaryDirectory() as tmp:
            code, out = run_probe(module, mutant, mut["probe"], tmp)
        results.append({**{k: mut[k] for k in ("id", "file")},
                        "status": "KILLED" if code != 0 else "SURVIVED",
                        "detail": out if code == 0 else "probe failed on mutant"})
    return results


def main(argv=None):
    p = argparse.ArgumentParser(description="AURA mutation check v1.1")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    results = run()
    killed = sum(1 for r in results if r["status"] == "KILLED")
    ok = killed == len(results) and len(results) >= 5
    if a.json:
        print(json.dumps({"result": "PASS" if ok else "FAIL",
                          "killed": killed, "total": len(results),
                          "mutations": results}, indent=2))
    else:
        for r in results:
            print(f"{r['status']:8} {r['id']} ({r['file']})")
            if r["status"] != "KILLED":
                print(f"         {r['detail']}")
        print(f"mutation-check: {'PASS' if ok else 'FAIL'} "
              f"{killed}/{len(results)} killed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
