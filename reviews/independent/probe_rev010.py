#!/usr/bin/env python3
"""Independent-verifier artefact (REV010-006/007 repaired): registered
maker, privileged roles only under admin authority, full acceptance
binding incl criteria/evidence generation/unique decision_id,
assertions on expected blocking.

REV010-007: fixture preparation is separated from the action under
test. A fixture-prep failure is a FAIL (exit 1, never "ALL BLOCKED");
only the action raising the expected invariant error counts as
BLOCKED, and an unexpected exception in the action is also FAIL.
Self-test: AURA_PROBE_SELFTEST_FIXTURE_FAIL=1 injects a fixture
failure and must exit non-zero without printing ALL BLOCKED.
Exit 0 only if every bypass is blocked as expected."""
import os, pathlib, sys, tempfile, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
from aura.invariants import InvariantMachine, InvariantError, new_state
from aura.engine import Engine, EngineError, acceptance_binding
EV = [{"result": "PASS", "dependency_mode": "real", "command": "make test",
       "exit_code": 0, "success": True}]
def bind(t):
    return dict(expected_task_id=t["id"], expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"], expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=t.get("criteria_hash"),
                expected_criteria_version=t.get("criteria_version"),
                expected_evidence_generation=t.get("evidence_generation", 0),
                decision_id=uuid.uuid4().hex)
def machine():
    m = InvariantMachine(new_state(criteria=["c"]))
    m.register_agent("ver", role="verifier", authority="admin")
    m.register_agent("maker", role="dev")
    m.register_agent("rev", role="reviewer", authority="admin")
    return m
def done(m, evidence=EV, **kw):
    m.submit("t", "dev", **kw); c = m.claim("t", "maker", "dev")
    m.complete("t", "maker", {"v": 1}, evidence=evidence,
               lease_generation=c["lease_generation"])
    return m.state["tasks"]["t"]

trials = []
def trial(name, setup, action):
    """setup() prepares the fixture and returns context; action(ctx)
    performs the bypass attempt. Fixture failure != blocked."""
    try:
        if os.environ.get("AURA_PROBE_SELFTEST_FIXTURE_FAIL") and not trials:
            raise RuntimeError("injected fixture-preparation failure (self-test)")
        ctx = setup()
    except Exception as e:
        trials.append((name, f"FIXTURE-FAIL {type(e).__name__}: {e}"))
        return
    try:
        action(ctx)
        trials.append((name, "ALLOWED - FAIL"))
    except (InvariantError, EngineError) as e:
        trials.append((name, f"BLOCKED {type(e).__name__}: {str(e)[:80]}"))
    except Exception as e:
        trials.append((name, f"ERROR-FAIL {type(e).__name__}: {str(e)[:80]}"))

def setup1():
    m = machine(); old = bind(done(m, requires_real=True))
    m.change_criteria(["c", "docs"], reviewed_by="rev")
    m.compatibility_review("t", "rev", reason="compatible")
    return m, old
trial("REV010-001 previous review after criteria revision", setup1,
      lambda ctx: ctx[0].verify("t", "ver", True, **ctx[1]))

def setup2():
    m = machine()
    t = done(m, requires_real=True, evidence=EV + [
        {"result": "PASS", "dependency_mode": "real", "command": "make x",
         "success": False, "exit_code": 1}])
    return m, bind(t)
trial("REV010-002 failed+successful evidence", setup2,
      lambda ctx: ctx[0].verify("t", "ver", True, **ctx[1]))

def setup3():
    m = machine()
    t = done(m, requires_real=True, evidence=[
        {"result": "PASS", "dependency_mode": "real", "command": "make x",
         "success": True, "exit_code": None}])
    return m, bind(t)
trial("REV010-002 null exit_code", setup3,
      lambda ctx: ctx[0].verify("t", "ver", True, **ctx[1]))

def setup4():
    m = machine(); t = done(m)
    return m, bind(t)
trial("self-approval", setup4,
      lambda ctx: ctx[0].verify("t", "maker", True, **ctx[1]))

def setup5():
    # ordinary interface must not mint a privileged verifier
    return machine(), None
trial("REV010-005 ordinary privileged registration", setup5,
      lambda ctx: ctx[0].register_agent("sneaky", role="verifier"))

for name, result in trials:
    print(name, "=>", result)
if not all(r.startswith("BLOCKED") for _, r in trials):
    print("FAIL: not all bypasses blocked as expected (fixture/error/allowed above)")
    sys.exit(1)
print("ALL BLOCKED AS EXPECTED")
