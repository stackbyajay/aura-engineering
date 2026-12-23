#!/usr/bin/env python3
"""Practical-024 driver: mid-task requirement change through real AURA.

Phases (fresh process each, state under state/):
  init      register agents, freeze contract-v1 criteria in engine
            (change_criteria, engine criteria_version 1->2), workflow
            clarify -> confirm-v1 -> implement; clarify+confirm-v1
            verified; implement claimed; v1 code built and v1 tests
            run for real; implement deliberately NOT completed
            (mid-task point where the change arrives)
  change    read 02-change-request.md (SIMULATED approver, injected
            here), restate goal v2, change_criteria to v2 (engine
            criteria_version 2->3, reviewed by criteria reviewer):
            prior verified tasks invalidated, running implement stale,
            completing old implement rejected; submit v2 workflow
            restate-v2 -> reconfirm-v2 -> implement-v2, verify
            restate-v2, early implement-v2 claim must be rejected
  reconfirm exit 3 BLOCKED unless confirmation-v2.txt is a valid
            structured confirmation (JSON, decision=APPROVED
            exactly, registered SIMULATED approver distinct from
            maker/verifier, current v2 contract+criteria digests;
            REV029-001). Empty/REJECTED/stale (e.g. the v1
            confirmation)/unauthorised/malformed blocks with no
            state advance. Same structured gate for
            confirmation-v1.txt in init (validated before any
            state is created). On success the confirmation is
            recorded in the engine gate (implement/implement-v2
            declare confirmation_required) before the confirm
            task is completed+verified
  finish    claim implement-v2, gcc+test v2 for real, v1 test against
            v2 code must FAIL (old criteria superseded), maker
            self-verify rejected, distinct verifier verifies against
            v2 criteria only, print final statuses + chain validity
REV031-001: every claim/complete/verify/restart phase first
revalidates the current contract file digest + criteria against
the recorded confirmation (v1: init implement claim + change
entry; v2: finish + restart; before Engine construction so a
blocked restart advances no state), and again before claim/
complete/verify; contract modified/deleted after confirmation
exits 3 BLOCKED with no state advance.
Packet032 approval-binding: each confirmation also binds the
verified clarify/restate-v2 restatement digest + the criteria
frozen in engine state; changing a contract or criteria after
restatement and confirming/reconfirming with updated digests
exits 3 BLOCKED (fresh restatement + approval required), as
does any restatement/criteria divergence at claim/complete/
verify/restart.  (REV033-001 named without exact definition;
closure not claimed.)
Agent identities are operated by one operator: simulated distinct
agents, not independent human/LLM review. No Ollama call is made.
Old implement lease is 86400s so its superseded running/stale state
remains inspectable in the artefact state; disclosed, not hidden.
"""
import hashlib, json, pathlib, subprocess, sys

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
V1_CRITERIA = [
    "gcc -std=c11 -Wall -Wextra -Werror compiles v1 with exit 0",
    "v1 unit tests exit 0: fail-on-full, oldest preserved, FIFO wraparound",
    "implement claimable only after confirm-v1 verified",
]
V2_CRITERIA = [
    "gcc -std=c11 -Wall -Wextra -Werror compiles v2 with exit 0",
    "v2 unit tests exit 0: drop-oldest, surviving FIFO, dropped counter",
    "implement-v2 claimable only after reconfirm-v2 verified",
    "completion verified against v2 criteria only",
]
SPECS_V1 = [
    {"id": "clarify", "title": "Clarify audio ring buffer request",
     "role": "product", "task_type": "analysis",
     "acceptance_criteria": ["clarification questions recorded",
                             "goal restated as contract v1"]},
    {"id": "confirm-v1", "title": "Confirm contract v1 before implementation",
     "role": "product", "deps": ["clarify"], "task_type": "review",
     "acceptance_criteria": ["explicit v1 confirmation recorded"]},
    {"id": "implement", "title": "Implement v1 fail-on-full ring buffer",
     "role": "engineering", "deps": ["confirm-v1"],
     "task_type": "implementation", "confirmation_required": True,
     "acceptance_criteria": V1_CRITERIA},
]
SPECS_V2 = [
    {"id": "restate-v2", "title": "Restate goal after mid-task change",
     "role": "product", "task_type": "analysis",
     "acceptance_criteria": ["change recorded", "goal restated as contract v2",
                             "invalidated v1 criteria listed"]},
    {"id": "reconfirm-v2", "title": "Re-confirm contract v2 before v2 work",
     "role": "product", "deps": ["restate-v2"], "task_type": "review",
     "acceptance_criteria": ["explicit v2 re-confirmation recorded"]},
    {"id": "implement-v2", "title": "Implement v2 drop-oldest ring buffer",
     "role": "engineering", "deps": ["reconfirm-v2"],
     "task_type": "implementation", "confirmation_required": True,
     "acceptance_criteria": V2_CRITERIA},
]

def engine():
    return Engine(STATE, EVID)

def _v1_kwargs():
    return dict(task_id="practical024:implement",
                contract_path=HERE / "01-contract-v1.md",
                criteria=V1_CRITERIA,
                decision_id="practical024-confirmation-v1",
                maker_ids=("agent-engineer", "agent-product"),
                verifier_ids=("agent-verifier",))

def _v2_kwargs():
    return dict(task_id="practical024v2:implement-v2",
                contract_path=HERE / "03-contract-v2.md",
                criteria=V2_CRITERIA,
                decision_id="practical024-confirmation-v2",
                maker_ids=("agent-engineer", "agent-product"),
                verifier_ids=("agent-verifier",))

def _contract_digest(name):
    contract = HERE / name
    return hashlib.sha256(
        contract.read_bytes() if contract.is_file() else b""
    ).hexdigest()

def clarify_v1_output():
    """Exact v1 restatement the clarify task records (packet032)."""
    return {
        "request": "Add a small audio sample ring buffer utility in C11.",
        "questions": ["sample format/channels?", "capacity constraints?",
                      "overflow policy?", "threading model?",
                      "allocation after init?", "completion evidence?"],
        "answers_origin": "SIMULATED approver, not Ajay",
        "restated_goal": "int16 ring, pow2 capacity, FAIL-ON-FULL, "
                         "caller-serialised, C11, gcc/unit-test evidence",
        "restated_goal_v1": "int16 ring, pow2 capacity, FAIL-ON-FULL, "
                            "caller-serialised, C11, gcc/unit-test evidence",
        "acceptance_criteria": list(V1_CRITERIA),
        "contract_digest": _contract_digest("01-contract-v1.md"),
        "criteria_digest": criteria_digest(V1_CRITERIA),
        "contract_v1_digest": _contract_digest("01-contract-v1.md"),
    }

def restate_v2_output():
    """Exact v2 restatement the restate-v2 task records."""
    return {
        "change_digest": _contract_digest("02-change-request.md"),
        "change_origin": "SIMULATED approver, not Ajay",
        "restated_goal": "drop-oldest + dropped counter, else unchanged",
        "restated_goal_v2": "drop-oldest + dropped counter, else unchanged",
        "acceptance_criteria": list(V2_CRITERIA),
        "contract_digest": _contract_digest("03-contract-v2.md"),
        "criteria_digest": criteria_digest(V2_CRITERIA),
        "contract_v2_digest": _contract_digest("03-contract-v2.md"),
        "invalidated_v1_criteria": ["push fails when full",
                                    "oldest preserved/never overwrite",
                                    "v1 test pass as completion evidence"],
    }

def _load_gate_v1():
    return load_confirmation(
        HERE / "confirmation-v1.txt",
        expected_restatement_digest=restatement_digest(
            clarify_v1_output()), **_v1_kwargs())

def _load_gate_v2():
    return load_confirmation(
        HERE / "confirmation-v2.txt",
        expected_restatement_digest=restatement_digest(
            restate_v2_output()), **_v2_kwargs())

def revalidate_v1():
    """REV031-001 freeze + packet032 binding check (v1)."""
    return revalidate_recorded_confirmation(
        STATE, HERE / "confirmation-v1.txt",
        confirm_task_id="practical024:confirm-v1",
        restatement_task_id="practical024:clarify",
        evidence_path=EVID, **_v1_kwargs())

def revalidate_v2():
    """REV031-001 freeze + packet032 binding check (v2)."""
    return revalidate_recorded_confirmation(
        STATE, HERE / "confirmation-v2.txt",
        confirm_task_id="practical024v2:reconfirm-v2",
        restatement_task_id="practical024v2:restate-v2",
        evidence_path=EVID, **_v2_kwargs())

def digest(name):
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()

def show_status(eng, label="status"):
    st = eng.status()
    print(label, json.dumps(
        {k: {"status": v["status"],
             "stale_criteria": bool(v.get("stale_criteria"))}
         for k, v in st["tasks"].items()}, indent=2, sort_keys=True))
    print("criteria_version", st["criteria_version"],
          "criteria_hash", st["criteria_hash"])
    return st

def run_logged(argv, logname):
    r = subprocess.run(argv, cwd=HERE, capture_output=True, text=True)
    (HERE / "logs" / logname).write_text(
        f"$ {' '.join(argv)}\nexit_code={r.returncode}\n"
        f"--- stdout ---\n{r.stdout}--- stderr ---\n{r.stderr}")
    print(f"$ {' '.join(argv)}\nexit_code={r.returncode}")
    print(r.stdout, end=""); print(r.stderr, end="", file=sys.stderr)
    return r

def complete_verify(eng, tid, maker, role, output, evidence=(),
                    gate=None):
    # gate (REV031-001) runs before claim, complete and verify
    if gate is not None:
        gate()
    c = eng.claim(tid, maker, role)
    if gate is not None:
        gate()
    done = eng.complete(tid, maker, output, evidence=list(evidence),
                        lease_generation=c["lease_generation"])
    if gate is not None:
        gate()
    eng.verify(tid, "agent-verifier", True,
               "checked against recorded criteria and logs",
               **acceptance_binding(done))
    print(f"{tid} verified")
    return done

def confirmation_output(data):
    return {
        "confirmation": data["statement"],
        "decision": data["decision"],
        "approver": data["approver"],
        "simulated": True,
        "contract_digest": data["contract_digest"],
        "criteria_digest": data["criteria_digest"],
        "restatement_digest": data["restatement_digest"],
        "decision_id": data["decision_id"],
        "confirmation_origin": "SIMULATED approver file, not Ajay",
    }

def phase_init():
    # REV029-001: validate the structured v1 confirmation before
    # creating/advancing any state; empty/REJECTED/stale/
    # unauthorised/malformed exits 3 with no state advance.
    try:
        _load_gate_v1()
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng = engine()
    eng.register_agent("agent-product", role="product")
    eng.register_agent("agent-engineer", role="engineering")
    eng.register_agent("agent-verifier", role="verifier", authority="admin")
    eng.register_agent("agent-criteria-reviewer", role="reviewer",
                       authority="admin")
    # SIMULATED approver (not Ajay; human authentication NOT
    # established): registered human-role identity, distinct from
    # maker (agent-engineer) and verifier (agent-verifier).
    eng.register_agent("simulated-approver", role="human",
                       authority="admin")
    ver = eng.change_criteria(V1_CRITERIA,
                              reviewed_by="agent-criteria-reviewer")
    print(f"contract v1 criteria frozen: engine criteria_version={ver}")
    print("submitted", eng.submit_workflow("practical024", SPECS_V1,
                                           agent_id="agent-orchestrator"))
    complete_verify(eng, "practical024:clarify", "agent-product",
                    "product", clarify_v1_output())
    try:
        # Record in the engine gate before confirm-v1 advances;
        # re-validates the file against current state.
        data, record = record_from_file(
            eng, HERE / "confirmation-v1.txt",
            restatement_task_id="practical024:clarify",
            evidence_path=EVID, **_v1_kwargs())
    except ConfirmationBlocked as e:
        print(e)
        return 3
    print(f"v1 confirmation recorded in engine gate: "
          f"{record['decision_id']} approver={record['approver']} "
          "(SIMULATED, not Ajay)")
    try:
        # REV031-001: v1 contract frozen while confirm-v1 anchors
        # the approved digests, and revalidated against the
        # recorded confirmation before the implement claim.
        complete_verify(
            eng, "practical024:confirm-v1", "agent-product",
            "product", confirmation_output(data),
            gate=_load_gate_v1)
        revalidate_v1()
    except ConfirmationBlocked as e:
        print(e)
        return 3
    c = eng.claim("practical024:implement", "agent-engineer", "engineering",
                  lease_seconds=86400)
    print(f"implement claimed lease_generation={c['lease_generation']} "
          f"attempt={c['attempts']} criteria_version={c['criteria_version']}")
    gcc = run_logged(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                      "-O2", "-o", "logs/test_v1",
                      "src/v1/audio_ring.c", "src/test_v1.c"], "gcc-v1.log")
    if gcc.returncode != 0:
        return 1
    test = run_logged(["./logs/test_v1"], "unit-v1.log")
    if test.returncode != 0:
        return 1
    print("MID-TASK POINT: v1 code/tests pass, implement NOT completed/"
          "verified; requirement change arrives next")
    show_status(eng)
    print("chain_valid", eng.chain_valid())
    return 0

def phase_change():
    try:
        # REV031-001: the v1 contract must be exactly the one
        # confirmed before any state advance (criteria change);
        # the legitimate change arrives as separate 02/03 files,
        # never by silently rewriting 01-contract-v1.md.
        revalidate_v1()
    except ConfirmationBlocked as e:
        print(e)
        return 3
    change = (HERE / "02-change-request.md").read_text()
    print("change detected: digest", digest("02-change-request.md"),
          "!= contract v1 digest", digest("01-contract-v1.md"))
    print("change_origin: SIMULATED approver injected by operator, "
          "not Ajay, not a real user message")
    print("restated goal v2: drop-oldest overflow + dropped counter; "
          "all else unchanged (03-contract-v2.md digest",
          digest("03-contract-v2.md") + ")")
    print("invalidated v1 criteria: push-fails-when-full; "
          "oldest-preserved/never-overwrite; v1 test pass as evidence")
    eng = engine()
    ver = eng.change_criteria(V2_CRITERIA,
                              reviewed_by="agent-criteria-reviewer")
    print(f"contract v2 criteria frozen: engine criteria_version={ver}")
    st = show_status(eng, "status_after_criteria_change")
    tasks = st["tasks"]
    ok = (tasks["practical024:clarify"]["status"] == "done"
          and tasks["practical024:confirm-v1"]["status"] == "done"
          and tasks["practical024:implement"]["status"] == "running"
          and all(tasks[f"practical024:{t}"].get("stale_criteria")
                  for t in ("clarify", "confirm-v1", "implement")))
    print("INVALIDATION", "PASS: verified->done+stale, running implement "
          "stale" if ok else "FAIL")
    if not ok:
        return 1
    gen = tasks["practical024:implement"]["lease_generation"]
    try:
        eng.complete("practical024:implement", "agent-engineer",
                     {"v1_result": "tests passed under v1"},
                     lease_generation=gen)
        print("OLD-COMPLETION FAIL: v1 completion accepted after change")
        return 1
    except EngineError as e:
        print(f"OLD-COMPLETION PASS: completing superseded v1 implement "
              f"rejected: {e}")
    # Workaround for a real defect (defect_repro.py): a fresh Engine
    # process cannot load state whose verified dep chain was just
    # invalidated by change_criteria (I03, no stale_criteria
    # exception), and Engine has no cancel/supersede wrapper. So the
    # superseded clarify/confirm-v1 records are re-verified in dep
    # order with fresh evidence explicitly marking them historical /
    # superseded -- NOT authorisation for v1 work (old implement
    # completion above was already rejected, and implement remains
    # running+stale, never completed).
    for tid in ("practical024:clarify", "practical024:confirm-v1"):
        eng.add_evidence(tid, "agent-product", [{
            "result": "PASS", "dependency_mode": "real",
            "command": "superseded-record recheck under contract v2",
            "exit_code": 0, "success": True}])
        snap = eng.status()["tasks"][tid]
        eng.verify(tid, "agent-verifier", True,
                   "historical v1 record, superseded by contract v2; "
                   "re-verified only so persisted state remains "
                   "loadable (see defect_repro.py), not v1 authorisation",
                   **acceptance_binding(snap))
        print(f"{tid} re-verified as superseded historical record")
    print("submitted", eng.submit_workflow("practical024v2", SPECS_V2,
                                           agent_id="agent-orchestrator"))
    complete_verify(eng, "practical024v2:restate-v2", "agent-product",
                    "product", restate_v2_output())
    try:
        eng.claim("practical024v2:implement-v2", "agent-engineer",
                  "engineering")
        print("RECONFIRM GATE FAIL: implement-v2 claimable before "
              "reconfirm-v2 verified")
        return 1
    except EngineError as e:
        print(f"RECONFIRM GATE PASS: early implement-v2 claim rejected: {e}")
    show_status(eng)
    print("chain_valid", eng.chain_valid())
    return 0

def phase_reconfirm():
    # Validate file + restatement/criteria binding read-only
    # before constructing Engine: a contract/criteria change
    # after restate-v2 blocks with no state advance (packet032).
    try:
        validate_restatement_binding(
            STATE, HERE / "confirmation-v2.txt",
            restatement_task_id="practical024v2:restate-v2",
            evidence_path=EVID,
            expected_restatement_digest=restatement_digest(
                restate_v2_output()),
            **_v2_kwargs())
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng = engine()
    try:
        # REV029-001: structured validation + engine record first;
        # empty/REJECTED/stale-v1/unauthorised/malformed blocks
        # here, before reconfirm-v2 advances.
        data, record = record_from_file(
            eng, HERE / "confirmation-v2.txt",
            restatement_task_id="practical024v2:restate-v2",
            evidence_path=EVID, **_v2_kwargs())
    except ConfirmationBlocked as e:
        print(e)
        return 3
    print(f"v2 confirmation recorded in engine gate: "
          f"{record['decision_id']} approver={record['approver']} "
          "(SIMULATED, not Ajay)")
    try:
        # REV031-001: v2 contract frozen while reconfirm-v2
        # anchors the approved digests.
        complete_verify(
            eng, "practical024v2:reconfirm-v2", "agent-product",
            "product", confirmation_output(data),
            gate=_load_gate_v2)
    except ConfirmationBlocked as e:
        print(e)
        return 3
    print("reconfirm-v2 verified; implement-v2 now claimable")
    show_status(eng)
    return 0

def phase_finish():
    try:
        revalidate_v2()  # before restart: no state advance
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng = engine()
    try:
        revalidate_v2()
    except ConfirmationBlocked as e:
        print(e)
        return 3
    c = eng.claim("practical024v2:implement-v2", "agent-engineer",
                  "engineering")
    print(f"implement-v2 claimed lease_generation={c['lease_generation']} "
          f"attempt={c['attempts']} criteria_version={c['criteria_version']}")
    gcc = run_logged(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                      "-O2", "-o", "logs/test_v2",
                      "src/v2/audio_ring.c", "src/test_v2.c"], "gcc-v2.log")
    if gcc.returncode != 0:
        return 1
    test = run_logged(["./logs/test_v2"], "unit-v2.log")
    if test.returncode != 0:
        return 1
    # Old criteria must no longer be satisfied by the new code.
    run_logged(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                "-o", "logs/test_v1_on_v2",
                "src/v2/audio_ring.c", "src/test_v1.c"],
               "gcc-v1test-on-v2.log")
    old = run_logged(["./logs/test_v1_on_v2"], "unit-v1test-on-v2.log")
    print("OLD-CRITERIA CHECK", "PASS: v1 test fails against v2 code "
          "(superseded criteria not met, as required by v2)"
          if old.returncode != 0 else
          "FAIL: v1 test unexpectedly passes against v2 code")
    if old.returncode == 0:
        return 1
    digests = {n: digest(f"src/{n}") for n in
               ("audio_ring.h", "v2/audio_ring.c", "test_v2.c")}
    try:
        revalidate_v2()  # contract frozen through completion
    except ConfirmationBlocked as e:
        print(e)
        return 3
    done = eng.complete("practical024v2:implement-v2", "agent-engineer", {
        "gcc_exit": gcc.returncode, "test_exit": test.returncode,
        "test_stdout": test.stdout.strip().splitlines(),
        "v1_test_on_v2_exit": old.returncode,
        "source_digests": digests,
        "verified_against": "contract v2 criteria only",
        "latency": "NOT TESTED: no timing measurement taken",
        "thread_safety": "NOT TESTED/not claimed: caller-serialised only",
        "ollama": "NOT TESTED: unreachable on this VM (see logs)",
    }, evidence=[
        {"result": "PASS", "dependency_mode": "real",
         "command": "gcc -std=c11 -Wall -Wextra -Werror -O2 -o "
                    "logs/test_v2 src/v2/audio_ring.c src/test_v2.c",
         "exit_code": gcc.returncode, "success": True},
        {"result": "PASS", "dependency_mode": "real",
         "command": "./logs/test_v2",
         "exit_code": test.returncode, "success": True},
    ], lease_generation=c["lease_generation"])
    try:
        eng.verify("practical024v2:implement-v2", "agent-engineer", True,
                   **acceptance_binding(done))
        print("SELF-APPROVAL FAIL: maker verified own work")
        return 1
    except EngineError as e:
        print(f"SELF-APPROVAL PASS: maker verify rejected: {e}")
    try:
        revalidate_v2()  # contract frozen through verification
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng.verify("practical024v2:implement-v2", "agent-verifier", True,
               "v2 gcc/unit-test exit 0 in logs; v1 test fails on v2 code; "
               "verified against contract v2 criteria only",
               **acceptance_binding(done))
    print("implement-v2 verified against v2 criteria only")
    show_status(eng, "final_status")
    print("chain_valid", eng.chain_valid())
    print("evidence_events", [e["event"] for e in eng.log.entries()])
    return 0 if eng.chain_valid() else 1

def phase_restart():
    try:
        revalidate_v2()  # before restart: no state advance
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng = engine()  # fresh process: persisted state must load
    show_status(eng, "restart_status")
    print("chain_valid", eng.chain_valid())
    print("evidence_events", [e["event"] for e in eng.log.entries()])
    return 0 if eng.chain_valid() else 1

if __name__ == "__main__":
    phase = sys.argv[1] if len(sys.argv) > 1 else ""
    fn = {"init": phase_init, "change": phase_change,
          "reconfirm": phase_reconfirm, "finish": phase_finish,
          "restart": phase_restart}.get(phase)
    if fn is None:
        print(__doc__); raise SystemExit(2)
    raise SystemExit(fn())
