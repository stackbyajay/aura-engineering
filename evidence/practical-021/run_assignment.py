#!/usr/bin/env python3
"""Practical-021 driver: one real AURA assignment, phase per process.

Phases (each a fresh process, state persisted under state/):
  init        register agents, submit workflow, complete+verify clarify,
              attempt early implement claim (must be rejected)
  confirm     requires a structured confirmation.txt (JSON,
              decision=APPROVED exactly, registered simulated
              approver distinct from maker/verifier, digests of
              the current contract+criteria; REV029-001). Empty/
              REJECTED/stale/unauthorised/malformed exits 3
              BLOCKED with no state advance. On success the
              confirmation is recorded in the engine gate
              (implement declares confirmation_required) before
              the confirm task is completed+verified
  crash-claim claim implement with 2s lease, then SIGKILL self
  finish      restart Engine (recovery), reclaim, gcc+tests for real,
              complete, distinct verifier verifies, print final status
REV031-001: crash-claim/finish first revalidate the current
01-clarification.md digest + criteria against the recorded
confirmation (before Engine construction, so a blocked restart
advances no state), and again before reclaim/complete/verify;
contract modified/deleted after confirmation exits 3 BLOCKED.
Packet032 approval-binding: the confirmation also binds the
verified clarify restatement digest; changing the contract or
criteria after restatement and confirming with updated digests
exits 3 BLOCKED (fresh restatement + approval required), as
does any restatement/criteria divergence at claim/complete/
verify/restart.  (REV033-001 named without exact definition;
closure not claimed.)
Agent identities are operated by this one operator: simulated distinct
agents, not independent LLM/human review. No Ollama call is made here.
"""
import hashlib, json, os, pathlib, signal, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from aura.confirmation_file import (ConfirmationBlocked,
                                    criteria_digest,
                                    load_confirmation,
                                    record_from_file,
                                    restatement_digest,
                                    revalidate_recorded_confirmation,
                                    validate_restatement_binding)
from aura.engine import Engine, EngineError, acceptance_binding

STATE = HERE / "state" / "state.json"
EVID = HERE / "state" / "evidence.jsonl"
WF = "practical021"
SPECS = [
    {"id": "clarify", "title": "Clarify ambiguous audio ring buffer request",
     "role": "product", "task_type": "analysis",
     "acceptance_criteria": ["clarification questions recorded",
                             "goal restated with acceptance criteria"]},
    {"id": "confirm", "title": "Confirm restated goal before implementation",
     "role": "product", "deps": ["clarify"], "task_type": "review",
     "acceptance_criteria": ["explicit confirmation recorded before implement"]},
    {"id": "implement", "title": "Implement SPSC int16 ring buffer in C11",
     "role": "engineering", "deps": ["confirm"], "task_type": "implementation",
     "confirmation_required": True,
     "acceptance_criteria": ["gcc -Wall -Wextra -Werror exit 0",
                             "unit tests exit 0",
                             "fail-on-full and FIFO wraparound tested"]},
]

def engine():
    return Engine(STATE, EVID)

def _confirm_kwargs():
    return dict(task_id=f"{WF}:implement",
                contract_path=HERE / "01-clarification.md",
                criteria=SPECS[2]["acceptance_criteria"],
                decision_id="practical021-confirmation-1",
                maker_ids=("agent-engineer", "agent-product"),
                verifier_ids=("agent-verifier",))

def clarify_output():
    """The exact restatement the clarify task records.

    Deterministic in the current contract bytes + criteria, so
    the confirm gate can recompute its digest: a contract or
    criteria change after restatement changes this digest and
    blocks against the confirmation/state anchor (packet032).
    """
    contract = HERE / "01-clarification.md"
    digest = hashlib.sha256(
        contract.read_bytes() if contract.is_file() else b""
    ).hexdigest()
    criteria = SPECS[2]["acceptance_criteria"]
    return {
        "request": "Make a low-latency audio ring buffer.",
        "questions": ["SPSC or MPMC?", "sample format/channels?",
                      "capacity usable in full?", "overflow policy?",
                      "allocation/locking constraints?",
                      "language/target/latency evidence?"],
        "answers_origin": "SIMULATED approver, not Ajay",
        "restated_goal": "SPSC int16 ring, power-of-two capacity, "
                         "fail-on-full, FIFO wraparound, C11, gcc tested",
        "acceptance_criteria": list(criteria),
        "contract_digest": digest,
        "criteria_digest": criteria_digest(criteria),
        "clarification_digest": digest,
    }

def _expected_restatement():
    return restatement_digest(clarify_output())

def _load_gate():
    return load_confirmation(
        HERE / "confirmation.txt",
        expected_restatement_digest=_expected_restatement(),
        **_confirm_kwargs())

def revalidate():
    """REV031-001 freeze + packet032 binding check."""
    return revalidate_recorded_confirmation(
        STATE, HERE / "confirmation.txt",
        confirm_task_id=f"{WF}:confirm",
        restatement_task_id=f"{WF}:clarify", evidence_path=EVID,
        **_confirm_kwargs())

def show(label, obj):
    print(label, json.dumps(obj, indent=2, sort_keys=True, default=str))

def phase_init():
    eng = engine()
    eng.register_agent("agent-product", role="product")
    eng.register_agent("agent-engineer", role="engineering")
    eng.register_agent("agent-verifier", role="verifier", authority="admin")
    # SIMULATED approver (not Ajay; human authentication NOT
    # established): registered human-role identity, distinct from
    # maker (agent-engineer) and verifier (agent-verifier).
    eng.register_agent("simulated-approver", role="human",
                       authority="admin")
    ids = eng.submit_workflow(WF, SPECS, agent_id="agent-orchestrator")
    show("submitted", ids)
    c = eng.claim(f"{WF}:clarify", "agent-product", "product")
    done = eng.complete(f"{WF}:clarify", "agent-product",
                        clarify_output(),
                        lease_generation=c["lease_generation"])
    eng.verify(f"{WF}:clarify", "agent-verifier", True,
               "questions, simulated answers and restated goal recorded",
               **acceptance_binding(done))
    print("clarify verified")
    try:
        eng.claim(f"{WF}:implement", "agent-engineer", "engineering")
        print("GATE FAIL: early implement claim was allowed")
        return 1
    except EngineError as e:
        print(f"GATE PASS: early implement claim rejected: {e}")
    show("status", {k: v["status"] for k, v in eng.status()["tasks"].items()})
    print("chain_valid", eng.chain_valid())
    return 0

def phase_confirm():
    # Validate file + restatement/criteria binding read-only
    # before constructing Engine: a contract/criteria change
    # after restatement blocks with no state advance (packet032).
    try:
        validate_restatement_binding(
            STATE, HERE / "confirmation.txt",
            restatement_task_id=f"{WF}:clarify", evidence_path=EVID,
            expected_restatement_digest=_expected_restatement(),
            **_confirm_kwargs())
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng = engine()
    try:
        # REV029-001: structured validation + engine record first;
        # any empty/REJECTED/stale/unauthorised/malformed file
        # blocks here, before the confirm task advances.
        data, record = record_from_file(
            eng, HERE / "confirmation.txt",
            restatement_task_id=f"{WF}:clarify",
            evidence_path=EVID, **_confirm_kwargs())
    except ConfirmationBlocked as e:
        print(e)
        return 3
    print(f"confirmation recorded in engine gate: {record['decision_id']} "
          f"approver={record['approver']} (SIMULATED, not Ajay)")
    try:
        # REV031-001: contract must not change between recording
        # the confirmation and claiming/completing/verifying the
        # confirm task that anchors its approved digests.
        _load_gate()
        c = eng.claim(f"{WF}:confirm", "agent-product", "product")
        _load_gate()
    except ConfirmationBlocked as e:
        print(e)
        return 3
    done = eng.complete(f"{WF}:confirm", "agent-product", {
        "confirmation": data["statement"],
        "decision": data["decision"],
        "approver": data["approver"],
        "simulated": True,
        "contract_digest": data["contract_digest"],
        "criteria_digest": data["criteria_digest"],
        "restatement_digest": data["restatement_digest"],
        "decision_id": data["decision_id"],
        "confirmation_origin": "SIMULATED approver file, not Ajay",
    }, lease_generation=c["lease_generation"])
    try:
        _load_gate()
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng.verify(f"{WF}:confirm", "agent-verifier", True,
               "confirmation present before implement claim",
               **acceptance_binding(done))
    print("confirm verified; implement now claimable")
    show("status", {k: v["status"] for k, v in eng.status()["tasks"].items()})
    return 0

def phase_crash_claim():
    try:
        revalidate()  # before Engine: blocked claim, no advance
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng = engine()
    try:
        revalidate()
    except ConfirmationBlocked as e:
        print(e)
        return 3
    c = eng.claim(f"{WF}:implement", "agent-engineer", "engineering",
                  lease_seconds=2)
    print(f"claimed implement lease_generation={c['lease_generation']} "
          f"attempt={c['attempts']}; simulating abrupt interruption (SIGKILL)",
          flush=True)
    os.kill(os.getpid(), signal.SIGKILL)
    return 0  # unreachable

def run_logged(argv, logname):
    r = subprocess.run(argv, cwd=HERE, capture_output=True, text=True)
    (HERE / "logs" / logname).write_text(
        f"$ {' '.join(argv)}\nexit_code={r.returncode}\n"
        f"--- stdout ---\n{r.stdout}--- stderr ---\n{r.stderr}")
    print(f"$ {' '.join(argv)}\nexit_code={r.returncode}")
    print(r.stdout, end=""); print(r.stderr, end="", file=sys.stderr)
    return r

def phase_finish():
    try:
        revalidate()  # before restart/recovery: no state advance
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng = engine()  # restart: expired-lease recovery happens on load
    st = eng.status()["tasks"][f"{WF}:implement"]
    print(f"after restart implement status={st['status']} "
          f"attempts={st['attempts']} assignee={st['assignee']}")
    if st["status"] != "ready":
        print("RECOVERY FAIL: expected ready after lease expiry")
        return 1
    print("RECOVERY PASS: interrupted task returned to ready")
    try:
        revalidate()
    except ConfirmationBlocked as e:
        print(e)
        return 3
    c = eng.claim(f"{WF}:implement", "agent-engineer", "engineering")
    print(f"reclaimed lease_generation={c['lease_generation']} "
          f"attempt={c['attempts']}")
    gcc = run_logged(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                      "-O2", "-o", "logs/test_spsc_ring",
                      "src/spsc_ring.c", "src/test_spsc_ring.c"],
                     "gcc.log")
    if gcc.returncode != 0:
        return 1
    test = run_logged(["./logs/test_spsc_ring"], "unit-tests.log")
    if test.returncode != 0:
        return 1
    digests = {n: hashlib.sha256((HERE / "src" / n).read_bytes()).hexdigest()
               for n in ("spsc_ring.h", "spsc_ring.c", "test_spsc_ring.c")}
    try:
        revalidate()  # contract frozen through completion
    except ConfirmationBlocked as e:
        print(e)
        return 3
    done = eng.complete(f"{WF}:implement", "agent-engineer", {
        "gcc_exit": gcc.returncode, "test_exit": test.returncode,
        "test_stdout": test.stdout.strip().splitlines(),
        "source_digests": digests,
        "latency": "NOT TESTED: no timing measurement taken",
        "ollama": "NOT TESTED: unavailable on this VM (see logs)",
    }, evidence=[
        {"result": "PASS", "dependency_mode": "real",
         "command": "gcc -std=c11 -Wall -Wextra -Werror -O2 -o "
                    "logs/test_spsc_ring src/spsc_ring.c src/test_spsc_ring.c",
         "exit_code": gcc.returncode, "success": True},
        {"result": "PASS", "dependency_mode": "real",
         "command": "./logs/test_spsc_ring",
         "exit_code": test.returncode, "success": True},
    ], lease_generation=c["lease_generation"])
    # maker cannot self-verify (real engine check), then verifier verifies
    try:
        eng.verify(f"{WF}:implement", "agent-engineer", True,
                   **acceptance_binding(done))
        print("SELF-APPROVAL FAIL: maker verified own work")
        return 1
    except EngineError as e:
        print(f"SELF-APPROVAL PASS: maker verify rejected: {e}")
    try:
        revalidate()  # contract frozen through verification
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng.verify(f"{WF}:implement", "agent-verifier", True,
               "gcc and unit-test exit 0 checked in logs; digests recorded",
               **acceptance_binding(done))
    show("final_status",
         {k: v["status"] for k, v in eng.status()["tasks"].items()})
    print("chain_valid", eng.chain_valid())
    print("evidence_events", [e["event"] for e in eng.log.entries()])
    return 0 if eng.chain_valid() else 1

if __name__ == "__main__":
    phase = sys.argv[1] if len(sys.argv) > 1 else ""
    fn = {"init": phase_init, "confirm": phase_confirm,
          "crash-claim": phase_crash_claim, "finish": phase_finish}.get(phase)
    if fn is None:
        print(__doc__); raise SystemExit(2)
    raise SystemExit(fn())
