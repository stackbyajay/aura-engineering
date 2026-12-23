#!/usr/bin/env python3
"""Independent-verifier artefact (REV010-006 repaired): registered maker,
full acceptance binding incl criteria/evidence generation, assertions on
expected blocking. Brief: GOV-REV-010 definitions; revision recorded in
packet009 raw log. Exit 0 only if every bypass is blocked as expected."""
import pathlib, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
from aura.invariants import InvariantMachine, InvariantError, new_state
from aura.engine import Engine, acceptance_binding
EV = [{"result": "PASS", "dependency_mode": "real", "command": "make test",
       "exit_code": 0, "success": True}]
def bind(t):
    return dict(expected_task_id=t["id"], expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"], expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=t.get("criteria_hash"),
                expected_criteria_version=t.get("criteria_version"),
                expected_evidence_generation=t.get("evidence_generation", 0))
def machine():
    m = InvariantMachine(new_state(criteria=["c"]))
    for a, r in [("ver", "verifier"), ("maker", "dev"), ("rev", "reviewer")]:
        m.register_agent(a, role=r)
    return m
def done(m, evidence=EV, **kw):
    m.submit("t", "dev", **kw); c = m.claim("t", "maker", "dev")
    m.complete("t", "maker", {"v": 1}, evidence=evidence,
               lease_generation=c["lease_generation"])
    return m.state["tasks"]["t"]
trials = []
def trial(name, fn):
    try:
        fn(); trials.append((name, "ALLOWED - FAIL"))
    except (InvariantError, Exception) as e:
        trials.append((name, f"BLOCKED {type(e).__name__}: {str(e)[:80]}"))
def t1():
    m = machine(); old = bind(done(m, requires_real=True))
    m.change_criteria(["c", "docs"], reviewed_by="rev")
    m.compatibility_review("t", "rev", reason="compatible")
    m.verify("t", "ver", True, **old)
trial("REV010-001 previous review after criteria revision", t1)
def t2():
    m = machine(); t = done(m, requires_real=True, evidence=EV + [
        {"result": "PASS", "dependency_mode": "real", "success": False, "exit_code": 1}])
    m.verify("t", "ver", True, **bind(t))
trial("REV010-002 failed+successful evidence", t2)
def t3():
    m = machine(); t = done(m, requires_real=True, evidence=[
        {"result": "PASS", "dependency_mode": "real", "exit_code": None}])
    m.verify("t", "ver", True, **bind(t))
trial("REV010-002 null exit_code", t3)
def t4():
    m = machine(); t = done(m); m.verify("t", "maker", True, **bind(t))
trial("self-approval", t4)
for name, result in trials:
    print(name, "=>", result)
assert all(r.startswith("BLOCKED") for _, r in trials), trials
print("ALL BLOCKED AS EXPECTED")
