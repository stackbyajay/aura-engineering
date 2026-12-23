#!/usr/bin/env python3
"""AI Engineering Operating Framework v1.1.0 - executable quality gate.
Validates an evidence manifest; rejects false completion (F01-F30).
Manifest schema: see docs/engineering/ENGINEERING_FRAMEWORK.md
Exit 0 = PASS, 1 = FAIL (gate violations), 2 = ERROR (malformed input).
"""
import argparse, json, sys
from pathlib import Path

STATUSES = {"PASS","FAIL","ERROR","BLOCKED","SKIPPED","NOT_TESTED","TIMED_OUT","CANCELLED","UNVERIFIED","NOT_APPLICABLE"}
FRAMEWORK_VERSION = "1.1.0"
GO_VERDICTS = ("GO", "PASS", "COMPLETE")

def validate(m):
    """Return list of (code, message) violations."""
    v = []
    if not isinstance(m, dict):
        return [("ERROR","manifest must be a JSON object")]
    commit = m.get("commit"); claims = m.get("claims") or []
    evidence = m.get("evidence") or []; findings = m.get("findings") or []
    review = m.get("review") or {}; approvals = m.get("approvals") or {}
    metrics = m.get("metrics") or {}; execution = m.get("execution") or {}
    ev_by_id = {e.get("id"): e for e in evidence if isinstance(e, dict)}
    # F09 stale evidence / malformed evidence
    for e in evidence:
        if e.get("commit") and commit and e["commit"] != commit:
            v.append(("F09", f"evidence {e.get('id')} is for {e['commit']}, not {commit}"))
        if e.get("result") not in STATUSES:
            v.append(("EVIDENCE", f"evidence {e.get('id')} invalid result {e.get('result')!r}"))
        # F05 failed command reported as pass
        if e.get("exit_code") not in (None, 0) and e.get("result") == "PASS":
            v.append(("F05", f"evidence {e.get('id')} exit_code={e['exit_code']} but result PASS"))
        # F03 mock labelled real
        if e.get("dependency_mode") == "mock" and e.get("integration_level") in ("real","L4","L5","L7"):
            v.append(("F03", f"evidence {e.get('id')} mock labelled {e.get('integration_level')}"))
    for c in claims:
        st = c.get("status"); ev_ids = c.get("evidence_ids") or []
        if st not in STATUSES:
            v.append(("STATUS", f"claim {c.get('id')} invalid status {st!r}")); continue
        if st == "PASS":
            # F01 completion with no evidence
            if not ev_ids:
                v.append(("F01", f"claim {c.get('id')} PASS with no evidence"))
            for eid in ev_ids:
                e = ev_by_id.get(eid)
                if e is None:
                    v.append(("F01", f"claim {c.get('id')} references missing evidence {eid}"))
                elif e.get("result") != "PASS":
                    v.append(("F05", f"claim {c.get('id')} PASS but evidence {eid} is {e.get('result')}"))
            # F02 unit pass but required real integration missing
            req = set(c.get("required_levels") or [])
            have = {ev_by_id[e].get("level") for e in ev_ids if e in ev_by_id}
            missing = req - have
            if missing:
                v.append(("F02", f"claim {c.get('id')} missing required levels {sorted(missing)}"))
            # F13 regression reintroduced
            if c.get("regression_of") and not c.get("regression_test_id"):
                v.append(("F13", f"claim {c.get('id')} regression fix without regression test"))
            # F15 deployment claimed without operational verification
            if c.get("kind") == "deployment" and "L7" not in have:
                v.append(("F15", f"claim {c.get('id')} deployment PASS without L7 evidence"))
    # F04 zero executions as 100% success
    executed = metrics.get("executed"); rate = metrics.get("success_rate_percent")
    if executed == 0 and rate not in (None, "N/A"):
        v.append(("F04", "0 executions but success_rate_percent is not N/A"))
    if metrics.get("builds_executed") == 0 and metrics.get("build_success_rate_percent") not in (None, "N/A"):
        v.append(("F04", "0 builds but build success rate is not N/A"))
    # F06 unresolved critical finding
    for f in findings:
        if f.get("severity") in ("P0","P1") and f.get("status") not in ("VERIFIED_CLOSED","ACCEPTED_RISK"):
            if m.get("verdict") in ("GO","PASS","COMPLETE"):
                v.append(("F06", f"finding {f.get('id')} {f.get('severity')} {f.get('status')} but verdict {m.get('verdict')}"))
        if f.get("status") == "ACCEPTED_RISK" and not f.get("accepted_by"):
            v.append(("F06", f"finding {f.get('id')} ACCEPTED_RISK without human accepted_by"))
    # F07 missing mandatory independent review
    if m.get("review_required") and review.get("status") != "COMPLETED":
        if m.get("verdict") in ("GO","PASS","COMPLETE"):
            v.append(("F07", "mandatory independent review not COMPLETED"))
    # F08 self-approval (incl. aliases)
    implementer = (m.get("implementer") or "").lower()
    aliases = {a.lower() for a in (m.get("implementer_aliases") or [])} | {implementer}
    for role in ("verifier","reviewer","approver"):
        who = (approvals.get(role) or review.get(role) or "")
        if who and who.lower() in aliases:
            v.append(("F08", f"{role} {who} is the implementer (self-approval)"))
    # F10 repeated unsuccessful corrections
    if execution.get("consecutive_failed_corrections", 0) > execution.get("max_failed_corrections", 3):
        if execution.get("state") not in ("BLOCKED","ESCALATED","HUMAN_DECISION_REQUIRED"):
            v.append(("F10", "correction attempts exceeded bound without escalation"))
    # F11 budget exceeded
    if execution.get("budget_used") is not None and execution.get("budget_limit") is not None:
        if execution["budget_used"] > execution["budget_limit"] and execution.get("state") not in ("BLOCKED","ESCALATED","HUMAN_DECISION_REQUIRED","CANCELLED"):
            v.append(("F11", "execution budget exceeded without stop/escalation"))
    # F12 interrupted workflow not recovered/blocked
    if execution.get("interrupted") and execution.get("state") in ("COMPLETE","PASS","GO"):
        v.append(("F12", "interrupted workflow claimed complete without recovery evidence"))
    # F14 acceptance criteria weakened
    ac = m.get("acceptance_criteria") or {}
    if ac.get("weakened_during_implementation") and not ac.get("change_reviewed_by"):
        v.append(("F14", "acceptance criteria weakened without independent review"))

    # ---- v1.1: F16-F30 ----
    # F16 duplicate claim/evidence ids (ambiguous evidence binding)
    for label, items in (("claim", claims), ("evidence", evidence)):
        seen = set()
        for it in items:
            if isinstance(it, dict) and it.get("id") in seen:
                v.append(("F16", f"duplicate {label} id {it.get('id')}"))
            if isinstance(it, dict):
                seen.add(it.get("id"))
    # F17 evidence completed before it started (fabricated/impossible timing)
    for e in evidence:
        if e.get("started") is not None and e.get("completed") is not None \
                and e["completed"] < e["started"]:
            v.append(("F17", f"evidence {e.get('id')} completed before started"))
    # F18 mock evidence satisfying a requires_real PASS claim (I10)
    for c in claims:
        if c.get("status") == "PASS" and c.get("requires_real"):
            modes = {ev_by_id[e].get("dependency_mode")
                     for e in (c.get("evidence_ids") or []) if e in ev_by_id}
            if "real" not in modes:
                v.append(("F18", f"claim {c.get('id')} requires real but "
                                 f"evidence modes are {sorted(str(x) for x in modes)}"))
    # F19 GO verdict with mandatory claim NOT_TESTED/UNVERIFIED/SKIPPED
    if m.get("verdict") in GO_VERDICTS:
        for c in claims:
            if c.get("mandatory") and c.get("status") in (
                    "NOT_TESTED", "UNVERIFIED", "SKIPPED", "BLOCKED"):
                v.append(("F19", f"mandatory claim {c.get('id')} is "
                                 f"{c.get('status')} but verdict {m.get('verdict')}"))
    # F20 finding VERIFIED_CLOSED without resolution evidence
    for f in findings:
        if f.get("status") == "VERIFIED_CLOSED" and not (
                f.get("resolution_evidence_ids") or f.get("regression_test_id")):
            v.append(("F20", f"finding {f.get('id')} VERIFIED_CLOSED without "
                             "resolution evidence/regression test"))
    # F21 review COMPLETED but anonymous or for a different commit
    if review.get("status") == "COMPLETED":
        if not review.get("reviewer"):
            v.append(("F21", "review COMPLETED without named reviewer"))
        if review.get("commit") and commit and review["commit"] != commit:
            v.append(("F21", f"review is for {review['commit']}, not {commit}"))
    # F22 metrics arithmetic inconsistent (passed+failed != executed, rate wrong)
    passed, failed = metrics.get("passed"), metrics.get("failed")
    if None not in (passed, failed, executed) and passed + failed != executed:
        v.append(("F22", f"passed({passed})+failed({failed}) != executed({executed})"))
    if passed is not None and failed is not None and (passed + failed) > 0 \
            and isinstance(rate, (int, float)):
        expected = round(100.0 * passed / (passed + failed), 1)
        if abs(rate - expected) > 0.15:
            v.append(("F22", f"success_rate_percent {rate} != {expected} "
                             "from passed/failed"))
    # F23 budget reset across restart (used went backwards, I07)
    prev_used = execution.get("previous_budget_used")
    if prev_used is not None and execution.get("budget_used") is not None \
            and execution["budget_used"] < prev_used \
            and not execution.get("budget_reset_approved_by"):
        v.append(("F23", "budget_used decreased across restart without "
                         "approved reset"))
    # F24 cancelled execution/task claimed as GO/complete (I05)
    if execution.get("state") == "CANCELLED" and m.get("verdict") in GO_VERDICTS:
        v.append(("F24", "cancelled execution with GO verdict"))
    for t in m.get("tasks") or []:
        if t.get("status") == "cancelled" and t.get("claimed_status") in (
                "verified", "done", "PASS", "COMPLETE"):
            v.append(("F24", f"task {t.get('id')} cancelled but claimed "
                             f"{t.get('claimed_status')}"))
    # F25 criteria hash changed from baseline without review (I09, cf. F14)
    if ac.get("baseline_hash") and ac.get("current_hash") \
            and ac["baseline_hash"] != ac["current_hash"] \
            and not ac.get("change_reviewed_by"):
        v.append(("F25", "acceptance criteria hash changed without review"))
    # F26 idempotency key reused with different payload (I08)
    seen_keys = {}
    for s in m.get("submissions") or []:
        key, payload = s.get("idempotency_key"), s.get("payload_hash")
        if key is None:
            continue
        if key in seen_keys and seen_keys[key] != payload:
            v.append(("F26", f"idempotency key {key} reused with "
                             "different payload"))
        seen_keys[key] = payload
    # F27 running task with expired lease at manifest generation (I04)
    generated = m.get("generated_at")
    for t in m.get("tasks") or []:
        if t.get("status") == "running" and generated is not None \
                and t.get("lease_expires") is not None \
                and t["lease_expires"] < generated:
            v.append(("F27", f"task {t.get('id')} running with expired lease"))
    # F28 active task whose dependency is not verified (I03)
    tasks_by_id = {t.get("id"): t for t in (m.get("tasks") or [])}
    for t in m.get("tasks") or []:
        if t.get("status") in ("running", "done", "verified"):
            for d in t.get("deps") or []:
                dep = tasks_by_id.get(d)
                if dep is None or dep.get("status") != "verified":
                    v.append(("F28", f"task {t.get('id')} {t.get('status')} "
                                     f"but dep {d} not verified"))
    # F29 secret material embedded in manifest (must be redacted)
    def _scan_secret(obj, path=""):
        if isinstance(obj, dict):
            for k, val in obj.items():
                lk = str(k).lower()
                if any(s in lk for s in ("api_key", "apikey", "password",
                                         "secret", "token")) \
                        and isinstance(val, str) and val \
                        and val not in ("REDACTED", "***"):
                    v.append(("F29", f"secret-like value at {path}{k} "
                                     "must be redacted"))
                _scan_secret(val, path + str(k) + ".")
        elif isinstance(obj, list):
            for i, val in enumerate(obj):
                _scan_secret(val, f"{path}[{i}].")
        elif isinstance(obj, str) and obj.startswith(("sk-", "ghp_")) \
                and len(obj) > 12:
            v.append(("F29", f"secret-like token at {path} must be redacted"))
    _scan_secret(m)
    # F30 score/verdict overrides a failing mandatory claim
    if m.get("verdict") in GO_VERDICTS or (
            isinstance(m.get("overall_score"), (int, float))
            and m["overall_score"] >= 80):
        for c in claims:
            if c.get("mandatory") and c.get("status") in (
                    "FAIL", "ERROR", "TIMED_OUT"):
                v.append(("F30", f"mandatory claim {c.get('id')} "
                                 f"{c.get('status')} overridden by "
                                 f"verdict/score"))
    return v

def main(argv=None):
    p = argparse.ArgumentParser(description="Engineering quality gate v"+FRAMEWORK_VERSION)
    p.add_argument("manifest"); p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    try:
        m = json.loads(Path(a.manifest).read_text())
    except Exception as e:
        print(f"ERROR: cannot read manifest: {e}"); return 2
    violations = validate(m)
    result = "PASS" if not violations else "FAIL"
    if a.json:
        print(json.dumps({"framework":FRAMEWORK_VERSION,"result":result,
            "violations":[{"code":c,"message":msg} for c,msg in violations]}, indent=2))
    else:
        print(f"quality-gate v{FRAMEWORK_VERSION}: {result}")
        for c,msg in violations: print(f"  [{c}] {msg}")
    return 0 if not violations else 1

if __name__ == "__main__":
    sys.exit(main())
