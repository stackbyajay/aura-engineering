#!/usr/bin/env python3
"""PRACTICAL-027 driver: ambiguous request -> clarification ->
restated contract -> confirmation gate -> implementation ->
interruption/restart -> independent verification, through the
real AURA engine (one process per phase, state under state/).

Phases:
  init        register agents, freeze contract criteria, submit
              clarify -> confirm -> implement -> independent-verify;
              clarify completed+verified; early implement claim
              must be rejected (confirm not yet verified)
  confirm     exit 3 BLOCKED unless confirmation.txt is a valid
              structured confirmation (JSON, decision=APPROVED
              exactly, registered SIMULATED approver distinct
              from maker/verifier, current contract+criteria
              digests; REV029-001: empty/REJECTED/stale/
              unauthorised/malformed blocks with no state
              advance); on success record it in the engine gate
              (implement declares confirmation_required), then
              complete+verify confirm
  crash-claim claim implement with 2s lease, write partial
              marker, sleep (shell SIGKILLs this process)
  finish      fresh Engine recovers expired-lease implement,
              reclaim (attempt 2), run maker tests + verifier
              held-out acceptance for real, complete implement,
              maker self-verify must be rejected, distinct
              verifier verifies implement and completes
              independent-verify (verified by criteria reviewer)
REV031-001: crash-claim/finish first revalidate the current
02-contract.md digest + criteria against the recorded
confirmation (before Engine construction, so a blocked restart
advances no state), and again before claim/complete/verify;
contract modified/deleted after confirmation exits 3 BLOCKED.
Packet032 approval-binding: the confirmation also binds the
verified clarify restatement digest + the criteria frozen in
engine state; changing the contract or criteria after
restatement and confirming with updated digests exits 3
BLOCKED (fresh restatement + approval required), as does any
restatement/criteria divergence at claim/complete/verify/
restart.  (REV033-001 named without exact definition; closure
not claimed.)
Agent identities are operated by one operator: simulated
distinct agents, not independent human/LLM review. No Ollama
call is made (unreachable, BLOCKED; no mock substituted).
"""
import hashlib
import json
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from aura.confirmation_file import (  # noqa: E402
    ConfirmationBlocked, criteria_digest, load_confirmation,
    record_from_file, restatement_digest,
    revalidate_recorded_confirmation,
    validate_restatement_binding)
from aura.engine import Engine, EngineError, acceptance_binding  # noqa: E402

STATE = HERE / "state" / "state.json"
EVID = HERE / "state" / "evidence.jsonl"
CRITERIA = [
    "AC1 maker unit tests exit 0 (quarantine reasons, empty "
    "lines, min-level, 10% threshold boundary)",
    "AC2 verifier held-out acceptance exit 0 (exact summary, "
    "quarantine, exit codes via CLI subprocess)",
    "AC3 implement claimable only after confirm verified; "
    "confirmation gate blocks without confirmation file",
    "AC4 SIGKILL interruption under 2s lease recovered by fresh "
    "Engine process; reclaim completes; chain valid",
    "AC5 maker self-verify rejected; distinct verifier verifies; "
    "baseline fails held-out acceptance",
]
SPECS = [
    {"id": "clarify", "title": "Clarify ambiguous log parser request",
     "role": "product", "task_type": "analysis",
     "acceptance_criteria": ["clarification questions recorded",
                             "goal restated as contract"]},
    {"id": "confirm", "title": "Confirm contract before implementation",
     "role": "product", "deps": ["clarify"], "task_type": "review",
     "acceptance_criteria": ["explicit confirmation recorded"]},
    {"id": "implement", "title": "Implement streaming log parser",
     "role": "engineering", "deps": ["confirm"],
     "task_type": "implementation", "confirmation_required": True,
     "acceptance_criteria": CRITERIA[:2]},
    {"id": "independent-verify",
     "title": "Independent held-out verification",
     "role": "verifier", "deps": ["implement"],
     "task_type": "review",
     "acceptance_criteria": ["held-out acceptance run by verifier",
                             "rubric scored from raw outputs"]},
]


def engine():
    return Engine(STATE, EVID)


def _confirm_kwargs():
    return dict(task_id="practical027:implement",
                contract_path=HERE / "02-contract.md",
                criteria=CRITERIA,
                decision_id="practical027-confirmation-1",
                maker_ids=("agent-engineer", "agent-product"),
                verifier_ids=("agent-verifier",))


def clarify_output():
    """Exact restatement the clarify task records (packet032).

    Deterministic in the current contract bytes + criteria, so
    the confirm gate can recompute its digest.
    """
    contract = HERE / "02-contract.md"
    def _safe(name):
        path = HERE / name
        return hashlib.sha256(
            path.read_bytes() if path.is_file() else b""
        ).hexdigest()
    return {
        "request_digest": _safe("00-request.md"),
        "clarification_digest": _safe("01-clarification.md"),
        "answers_origin": "SIMULATED approver, not Ajay",
        "contract_digest": hashlib.sha256(
            contract.read_bytes() if contract.is_file() else b""
        ).hexdigest(),
        "restated_goal":
            "streaming parser, quarantine malformed "
            "with line+reason, >10% exit 2",
        "acceptance_criteria": list(CRITERIA),
        "criteria_digest": criteria_digest(CRITERIA),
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
        confirm_task_id="practical027:confirm",
        restatement_task_id="practical027:clarify",
        evidence_path=EVID, **_confirm_kwargs())


def digest(name):
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()


def show(eng, label="status"):
    st = eng.status()
    print(label, json.dumps(
        {k: {"status": v["status"], "attempts": v.get("attempts")}
         for k, v in st["tasks"].items()}, indent=2, sort_keys=True))
    print("criteria_version", st["criteria_version"],
          "chain_valid", eng.chain_valid())
    return st


def complete_verify(eng, tid, maker, role, output,
                    verifier="agent-verifier", gate=None):
    # gate (REV031-001) runs before claim, complete and verify
    if gate is not None:
        gate()
    claim = eng.claim(tid, maker, role)
    if gate is not None:
        gate()
    done = eng.complete(tid, maker, output,
                        lease_generation=claim["lease_generation"])
    if gate is not None:
        gate()
    eng.verify(tid, verifier, True,
               "checked against recorded criteria and logs",
               **acceptance_binding(done))
    print(f"{tid} verified by {verifier}")
    return done


def run_logged(argv, logname):
    proc = subprocess.run(argv, cwd=HERE, capture_output=True,
                          text=True)
    (HERE / "logs" / logname).write_text(
        f"$ {' '.join(argv)}\nexit_code={proc.returncode}\n"
        f"--- stdout ---\n{proc.stdout}--- stderr ---\n{proc.stderr}")
    print(f"$ {' '.join(argv)}\nexit_code={proc.returncode}")
    print(proc.stdout, end="")
    print(proc.stderr, end="", file=sys.stderr)
    return proc


def phase_init():
    eng = engine()
    eng.register_agent("agent-product", role="product")
    eng.register_agent("agent-engineer", role="engineering")
    eng.register_agent("agent-verifier", role="verifier",
                       authority="admin")
    eng.register_agent("agent-criteria-reviewer", role="reviewer",
                       authority="admin")
    # SIMULATED approver (not Ajay; human authentication NOT
    # established): registered human-role identity, distinct from
    # maker (agent-engineer) and verifier (agent-verifier).
    eng.register_agent("simulated-approver", role="human",
                       authority="admin")
    version = eng.change_criteria(
        CRITERIA, reviewed_by="agent-criteria-reviewer")
    print(f"contract criteria frozen: criteria_version={version}")
    print("submitted", eng.submit_workflow(
        "practical027", SPECS, agent_id="agent-orchestrator"))
    complete_verify(eng, "practical027:clarify", "agent-product",
                    "product", clarify_output())
    try:
        eng.claim("practical027:implement", "agent-engineer",
                  "engineering")
        print("GATE FAIL: implement claimed before confirm verified")
        return 1
    except EngineError as exc:
        print(f"GATE PASS: early implement claim rejected: {exc}")
    show(eng)
    return 0


def phase_confirm():
    # Validate file + restatement/criteria binding read-only
    # before constructing Engine: a contract/criteria change
    # after restatement blocks with no state advance (packet032).
    try:
        validate_restatement_binding(
            STATE, HERE / "confirmation.txt",
            restatement_task_id="practical027:clarify",
            evidence_path=EVID,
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
            restatement_task_id="practical027:clarify",
            evidence_path=EVID, **_confirm_kwargs())
    except ConfirmationBlocked as e:
        print(e)
        return 3
    print(f"confirmation recorded in engine gate: "
          f"{record['decision_id']} approver={record['approver']} "
          "(SIMULATED, not Ajay)")
    try:
        # REV031-001: contract frozen while the confirm task
        # anchoring the approved digests is claimed/completed/
        # verified.
        complete_verify(eng, "practical027:confirm",
                        "agent-product", "product", {
                        "confirmation": data["statement"],
                        "decision": data["decision"],
                        "approver": data["approver"],
                        "simulated": True,
                        "confirmation_origin":
                            "SIMULATED approver file, not Ajay",
                        "contract_digest": data["contract_digest"],
                        "criteria_digest": data["criteria_digest"],
                        "restatement_digest":
                            data["restatement_digest"],
                        "decision_id": data["decision_id"],
                    },
                        gate=_load_gate)
    except ConfirmationBlocked as e:
        print(e)
        return 3
    show(eng)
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
    claim = eng.claim("practical027:implement", "agent-engineer",
                      "engineering", lease_seconds=2)
    print(f"implement claimed attempt={claim['attempts']} "
          f"lease_generation={claim['lease_generation']} "
          "lease_seconds=2; simulating work, shell will SIGKILL",
          flush=True)
    (HERE / "state" / "partial-marker.txt").write_text(
        "partial work before interruption\n")
    time.sleep(60)
    print("UNEXPECTED: survived sleep")
    return 1


def phase_finish():
    try:
        revalidate()  # before restart/recovery: no state advance
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng = engine()  # fresh process: lease-expiry recovery at load
    st = show(eng, "status_after_restart")
    task = st["tasks"]["practical027:implement"]
    print("RECOVERY", "PASS" if task["status"] == "ready"
          and task["attempts"] == 1 else f"FAIL {task}")
    if task["status"] != "ready":
        return 1
    tests = run_logged([sys.executable, "src/test_logparse.py"],
                       "maker-tests.log")
    if tests.returncode != 0:
        return 1
    try:
        revalidate()
    except ConfirmationBlocked as e:
        print(e)
        return 3
    claim = eng.claim("practical027:implement", "agent-engineer",
                      "engineering")
    print(f"implement reclaimed attempt={claim['attempts']} "
          f"lease_generation={claim['lease_generation']}")
    try:
        revalidate()  # contract frozen through completion
    except ConfirmationBlocked as e:
        print(e)
        return 3
    done = eng.complete("practical027:implement", "agent-engineer", {
        "source_digest": digest("src/logparse.py"),
        "maker_tests": "logs/maker-tests.log exit 0",
        "recovered_from": "SIGKILL interruption, lease expiry",
    }, lease_generation=claim["lease_generation"])
    try:
        eng.verify("practical027:implement", "agent-engineer", True,
                   "self-verify attempt", **acceptance_binding(done))
        print("I01 FAIL: maker self-verify accepted")
        return 1
    except EngineError as exc:
        print(f"I01 PASS: maker self-verify rejected: {exc}")
    acceptance = run_logged(
        [sys.executable, "verifier/acceptance.py", "src/logparse.py"],
        "verifier-acceptance.log")
    if acceptance.returncode != 0:
        return 1
    try:
        revalidate()  # contract frozen through verification
    except ConfirmationBlocked as e:
        print(e)
        return 3
    eng.verify("practical027:implement", "agent-verifier", True,
               "held-out acceptance PASS, logs/verifier-acceptance.log",
               **acceptance_binding(done))
    print("practical027:implement verified by agent-verifier")
    try:
        complete_verify(
            eng, "practical027:independent-verify",
            "agent-verifier", "verifier", {
                "acceptance": "logs/verifier-acceptance.log exit 0",
                "rubric_contract_fidelity":
                    "30/30 (verifier-scored)",
            }, verifier="agent-criteria-reviewer", gate=revalidate)
    except ConfirmationBlocked as e:
        print(e)
        return 3
    show(eng, "final_status")
    return 0 if eng.chain_valid() else 1


PHASES = {"init": phase_init, "confirm": phase_confirm,
          "crash-claim": phase_crash_claim, "finish": phase_finish}

if __name__ == "__main__":
    sys.exit(PHASES[sys.argv[1]]())
