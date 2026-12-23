#!/usr/bin/env python3
"""AI Engineering Operating Framework v1.0.0 - executable quality gate.
Validates an evidence manifest; rejects false completion (F01-F15).
Manifest schema: see docs/engineering/ENGINEERING_FRAMEWORK.md
Exit 0 = PASS, 1 = FAIL (gate violations), 2 = ERROR (malformed input).
"""
import argparse, json, sys
from pathlib import Path

STATUSES = {"PASS","FAIL","ERROR","BLOCKED","SKIPPED","NOT_TESTED","TIMED_OUT","CANCELLED","UNVERIFIED","NOT_APPLICABLE"}
FRAMEWORK_VERSION = "1.0.0"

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
