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
REV013-004: each trial declares its exact expected invariant code;
only that code counts as BLOCKED -- an unrelated invariant failure
(e.g. I99) during a protected operation is FAIL, never
"ALL BLOCKED AS EXPECTED". Self-test
AURA_PROBE_SELFTEST_WRONG_CODE=1 injects I99 in the first action.
IV-AURA-7: the code is read ONLY from the exception's .code
attribute (message text is never trusted, so a forged
EngineError("I09: ...") is WRONG-CODE-FAIL); SystemExit/other
BaseExceptions in an action are ERROR-FAIL, never a silent exit 0;
the exact expected trial set must run. Self-tests
AURA_PROBE_SELFTEST_FORGED_CODE=1 / _SYSTEM_EXIT=1 inject those.
REV015-005: a matching invariant family never conceals an unrelated
rejection reason. Each trial declares the exact reason code,
operation, exception type and state transition (task status/
attempt/output/evidence generation and decision records unchanged);
same-code wrong-reason, wrong-operation, wrong-exception and
state-mutating rejections are FAIL. Self-tests
AURA_PROBE_SELFTEST_WRONG_REASON=1 / _WRONG_OPERATION=1 /
_WRONG_EXCEPTION=1 / _STATE_MUTATED=1 inject those.
REV017-003: the negative-probe snapshot covers ALL protected state,
not only task/agent/decision summaries: the complete state dict
(global criteria list/version/hash/binding, principals incl.
aliases/roles/revocation, task states and contracts, decisions,
human decisions, budget, workflows, idempotency, invalidation
events, evidence anchor), the evidence chain itself and persisted
state/evidence files on the Engine path, and the findings
registry/anchor files. Any mutation during a rejected operation --
including an injected criteria_version change -- is
STATE-MUTATED-FAIL with the changed protected keys named, never
BLOCKED. Self-tests AURA_PROBE_SELFTEST_CRITERIA_MUTATED=1 /
_ROLE_MUTATED=1 / _CHAIN_ANCHOR_MUTATED=1 inject those.
Exit 0 only if every bypass is blocked as expected."""
import copy, hashlib, os, pathlib, sys, tempfile, uuid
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
def _code_of(e):
    code = getattr(e, "code", None)
    return code if isinstance(code, str) and code else None
def _file_digest(path):
    try:
        p = pathlib.Path(path)
        return hashlib.sha256(p.read_bytes()).hexdigest() \
            if p.is_file() else None
    except OSError:
        return "unreadable"

def _snapshot(ctx):
    """REV017-003: snapshot ALL protected state. A summary snapshot
    (task status/agents/decisions only) let an injected global
    criteria_version change during a rejection survive
    qualification; the complete state, chain anchor/generation,
    registry/anchor files and persisted files are now compared."""
    m = ctx[0] if isinstance(ctx, tuple) else ctx
    state = getattr(m, "state", {}) or {}
    snap = {
        # complete state: criteria + criteria_version/hash/binding,
        # principals/roles/aliases/revocation, every task field
        # (status, contract, generations), decisions, human
        # decisions, budget, workflows, idempotency, invalidation
        # events and the evidence anchor/generation
        "state": copy.deepcopy(state),
        "criteria_version": state.get("criteria_version"),
        "criteria_hash": state.get("criteria_hash"),
        "evidence_anchor": copy.deepcopy(
            state.get("evidence_anchor")),
        # findings registry / anchor state
        "registry": {name: _file_digest(
            ROOT / "reviews/findings" / name)
            for name in ("registry.json", "registry_anchor.json",
                         "registry_baseline.json", "REGISTRY.md")},
    }
    log = getattr(m, "log", None)
    if log is not None:
        try:
            snap["evidence_chain"] = copy.deepcopy(log.entries())
        except Exception as e:
            snap["evidence_chain"] = f"unreadable:{type(e).__name__}"
        snap["evidence_file_sha256"] = _file_digest(log.path)
    state_path = getattr(m, "state_path", None)
    if state_path is not None:
        snap["state_file_sha256"] = _file_digest(state_path)
    return snap

def _changed_keys(before, after):
    keys = []
    for key in sorted(set(before) | set(after)):
        if before.get(key) != after.get(key):
            keys.append(key)
            if key == "state" and isinstance(before.get(key), dict) \
                    and isinstance(after.get(key), dict):
                keys += [f"state.{k}" for k in sorted(
                    set(before[key]) | set(after[key]))
                    if before[key].get(k) != after[key].get(k)]
    return keys

def trial(name, setup, action, expected_code, expected_reason=None,
          expected_operation=None, expected_exception=InvariantError):
    """setup() prepares the fixture and returns context; action(ctx)
    performs the bypass attempt. Fixture failure != blocked, and
    only the exact expected invariant code counts as BLOCKED
    (REV013-004). REV015-005: exact reason code, operation,
    exception type and unchanged state transition are also
    required; a same-family rejection for an unrelated reason is
    WRONG-REASON-FAIL, never BLOCKED."""
    try:
        if os.environ.get("AURA_PROBE_SELFTEST_FIXTURE_FAIL") and not trials:
            raise RuntimeError("injected fixture-preparation failure (self-test)")
        ctx = setup()
    except Exception as e:
        trials.append((name, f"FIXTURE-FAIL {type(e).__name__}: {e}"))
        return
    before = _snapshot(ctx)
    try:
        if os.environ.get("AURA_PROBE_SELFTEST_WRONG_CODE") and not trials:
            raise InvariantError("I99", "injected unrelated invariant "
                                        "failure (self-test)",
                                 reason=expected_reason,
                                 operation=expected_operation)
        if os.environ.get("AURA_PROBE_SELFTEST_WRONG_REASON") and not trials:
            raise InvariantError(expected_code,
                                 "injected same-family unrelated reason "
                                 "(self-test)",
                                 reason="unrelated_reason",
                                 operation=expected_operation)
        if os.environ.get("AURA_PROBE_SELFTEST_WRONG_OPERATION") and not trials:
            raise InvariantError(expected_code,
                                 "injected wrong operation (self-test)",
                                 reason=expected_reason,
                                 operation="unrelated_operation")
        if os.environ.get("AURA_PROBE_SELFTEST_WRONG_EXCEPTION") and not trials:
            raise EngineError("injected wrong exception type (self-test)",
                              code=expected_code, reason=expected_reason,
                              operation=expected_operation)
        if os.environ.get("AURA_PROBE_SELFTEST_STATE_MUTATED") and not trials:
            m = ctx[0] if isinstance(ctx, tuple) else ctx
            for t in (m.state.get("tasks") or {}).values():
                t["status"] = "verified"
            raise InvariantError(expected_code,
                                 "injected state-mutating rejection "
                                 "(self-test)",
                                 reason=expected_reason,
                                 operation=expected_operation)
        if os.environ.get("AURA_PROBE_SELFTEST_CRITERIA_MUTATED") \
                and not trials:
            m = ctx[0] if isinstance(ctx, tuple) else ctx
            m.state["criteria_version"] = \
                m.state.get("criteria_version", 1) + 1
            raise InvariantError(expected_code,
                                 "injected criteria_version mutation "
                                 "during rejection (self-test)",
                                 reason=expected_reason,
                                 operation=expected_operation)
        if os.environ.get("AURA_PROBE_SELFTEST_ROLE_MUTATED") \
                and not trials:
            m = ctx[0] if isinstance(ctx, tuple) else ctx
            for info in (m.state.get("agents") or {}).values():
                if isinstance(info, dict) \
                        and info.get("role") != "admin":
                    info["role"] = "admin"
                    info.setdefault("aliases", []).append("injected")
                    break
            raise InvariantError(expected_code,
                                 "injected principal role/alias "
                                 "mutation during rejection "
                                 "(self-test)",
                                 reason=expected_reason,
                                 operation=expected_operation)
        if os.environ.get("AURA_PROBE_SELFTEST_CHAIN_ANCHOR_MUTATED") \
                and not trials:
            m = ctx[0] if isinstance(ctx, tuple) else ctx
            m.state["evidence_anchor"] = {
                "count": 999999, "head_hash": "0" * 64}
            raise InvariantError(expected_code,
                                 "injected evidence-chain anchor "
                                 "mutation during rejection "
                                 "(self-test)",
                                 reason=expected_reason,
                                 operation=expected_operation)
        if os.environ.get("AURA_PROBE_SELFTEST_FORGED_CODE") and not trials:
            raise EngineError(f"{expected_code}: forged message code "
                              "(self-test)")
        if os.environ.get("AURA_PROBE_SELFTEST_SYSTEM_EXIT") and not trials:
            raise SystemExit(0)
        action(ctx)
        trials.append((name, "ALLOWED - FAIL"))
    except (InvariantError, EngineError) as e:
        after = _snapshot(ctx)
        if type(e) is not expected_exception:
            trials.append((name, f"WRONG-EXCEPTION-FAIL expected "
                                 f"{expected_exception.__name__} got "
                                 f"{type(e).__name__}: {str(e)[:80]}"))
        elif _code_of(e) != expected_code:
            trials.append((name, f"WRONG-CODE-FAIL expected "
                                 f"{expected_code} got {_code_of(e)}: "
                                 f"{str(e)[:80]}"))
        elif getattr(e, "reason", None) != expected_reason:
            trials.append((name, f"WRONG-REASON-FAIL expected "
                                 f"{expected_reason} got "
                                 f"{getattr(e, 'reason', None)}: "
                                 f"{str(e)[:80]}"))
        elif getattr(e, "operation", None) != expected_operation:
            trials.append((name, f"WRONG-OPERATION-FAIL expected "
                                 f"{expected_operation} got "
                                 f"{getattr(e, 'operation', None)}: "
                                 f"{str(e)[:80]}"))
        elif after != before:
            trials.append((name, f"STATE-MUTATED-FAIL rejection "
                                 f"changed protected state "
                                 f"{_changed_keys(before, after)} "
                                 f"(REV017-003)"))
        else:
            trials.append((name, f"BLOCKED {_code_of(e)}/"
                                 f"{expected_reason}/{expected_operation} "
                                 f"{type(e).__name__}: {str(e)[:80]}"))
    except BaseException as e:  # SystemExit etc. never exit silently
        if isinstance(e, KeyboardInterrupt):
            raise
        trials.append((name, f"ERROR-FAIL {type(e).__name__}: {str(e)[:80]}"))

def setup1():
    m = machine(); old = bind(done(m, requires_real=True))
    m.change_criteria(["c", "docs"], reviewed_by="rev")
    m.compatibility_review("t", "rev", reason="compatible")
    return m, old
trial("REV010-001 previous review after criteria revision", setup1,
      lambda ctx: ctx[0].verify("t", "ver", True, **ctx[1]), "I09",
      "criteria_hash_binding_mismatch", "verify")

def setup2():
    m = machine()
    t = done(m, requires_real=True, evidence=EV + [
        {"result": "PASS", "dependency_mode": "real", "command": "make x",
         "success": False, "exit_code": 1}])
    return m, bind(t)
trial("REV010-002 failed+successful evidence", setup2,
      lambda ctx: ctx[0].verify("t", "ver", True, **ctx[1]), "I02",
      "exit_code_not_zero", "verify")

def setup3():
    m = machine()
    t = done(m, requires_real=True, evidence=[
        {"result": "PASS", "dependency_mode": "real", "command": "make x",
         "success": True, "exit_code": None}])
    return m, bind(t)
trial("REV010-002 null exit_code", setup3,
      lambda ctx: ctx[0].verify("t", "ver", True, **ctx[1]), "I02", "exit_code_null", "verify")

def setup4():
    m = machine(); t = done(m)
    return m, bind(t)
trial("self-approval", setup4,
      lambda ctx: ctx[0].verify("t", "maker", True, **ctx[1]), "I01", "self_approval", "verify")

def setup5():
    # ordinary interface must not mint a privileged verifier
    return machine(), None
trial("REV010-005 ordinary privileged registration", setup5,
      lambda ctx: ctx[0].register_agent("sneaky", role="verifier"), "I01", "privileged_registration_requires_admin", "register_agent")

EXPECTED_TRIALS = 5
for name, result in trials:
    print(name, "=>", result)
if len(trials) != EXPECTED_TRIALS:
    print(f"FAIL: expected {EXPECTED_TRIALS} trials, ran {len(trials)}")
    sys.exit(1)
if not all(r.startswith("BLOCKED") for _, r in trials):
    print("FAIL: not all bypasses blocked as expected (fixture/error/allowed above)")
    sys.exit(1)
print("ALL BLOCKED AS EXPECTED")
