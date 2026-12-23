#!/usr/bin/env python3
"""Mutation check (Framework v1.1): prove the invariant/gate tests bite.

Each mutation is applied to a temp copy of the target module; a probe that
passes on the original must FAIL (probe assertion) on the mutant.

REV008 reason-specific classification -- a mutant is KILLED only when the
probe's own assertion fails on it. Everything else is classified, never
counted as killed:
  KILLED   probe's own assertion (trusted code-object origin,
           REV013-003; whole-chain + observed-raise, IV-AURA-6)
           failed on mutant (reason=probe_assertion_failed)
  SURVIVED probe passed on mutant (probe_passed_on_mutant)
  ERROR    probe failed on original (probe_failed_on_original) or the
           mutant broke the probe harness (probe_harness_error_on_mutant)
  INVALID  anchor missing/ambiguous (anchor_not_found/anchor_ambiguous),
           or source/probe/mutant does not compile (*_syntax_error)
  TIMEOUT  probe timed out (original_timeout/mutant_timeout)
  NOT_RUN  mutant never executed (source_missing); mutant_executed=False
           is also set for INVALID/ERROR/TIMEOUT before the mutant stage.
REV015-005: invariant probes assert the exact reason code,
operation and unchanged state transition, not merely the invariant
family -- a same-family rejection for an unrelated reason fails the
probe on the original (ERROR), never counts as KILLED.
Exit 0 all killed, 1 otherwise, 2 setup error.
"""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

INV_PROBE_HEAD = "from invariants import InvariantMachine, InvariantError, new_state\n"
BIND = ('t=m.state["tasks"]["a"]\n'
        'bind=dict(expected_task_id=t["id"],'
        'expected_contract_id=t["contract_id"],'
        'expected_output_hash=t["output_hash"],'
        'expected_attempt=t["attempts"],'
        'expected_lease_generation=t["completed_lease_generation"],'
        'expected_criteria_hash=m.state["criteria_hash"],'
        'expected_criteria_version=m.state["criteria_version"],'
        'expected_evidence_generation=t["evidence_generation"],'
        'decision_id="mutation-probe-decision")\n')


# REV020-001/004: intake-checker probes must construct a canonical
# registry bound by baseline+anchor, or the checker fails closed
# before reaching the behaviour under mutation.
CANON_REGISTRY_PROBE = """
def write_registry(pairs):
    findings = [{"id": rid, "definition": "definition for " + rid,
                 "severity": sev,
                 "status": "FIXED_PENDING_VERIFICATION",
                 "regression": "test_" + rid, "source": "probe"}
                for rid, sev in pairs]
    registry = {"registry_version": 2, "findings": findings,
                "superseded_history": [], "history_notes": []}
    baseline = {f["id"]: hashlib.sha256(
        f["definition"].encode()).hexdigest() for f in findings}
    reg_bytes = (json.dumps(registry, indent=2, sort_keys=True)
                 + "\\n").encode()
    base_bytes = (json.dumps(baseline, indent=2, sort_keys=True)
                  + "\\n").encode()
    root = pathlib.Path(".")
    (root / "reviews/findings/registry.json").write_bytes(reg_bytes)
    (root / "reviews/findings/registry_baseline.json").write_bytes(
        base_bytes)
    (root / "reviews/findings/registry_anchor.json").write_text(
        json.dumps({"anchor_version": 1,
                    "baseline_sha256": hashlib.sha256(
                        base_bytes).hexdigest(),
                    "note": "probe anchor",
                    "registry_sha256": hashlib.sha256(
                        reg_bytes).hexdigest()},
                   indent=2, sort_keys=True) + "\\n")
"""

MUTATIONS = [
    {"id": "M1-I01-self-approval", "file": "src/aura/invariants.py",
     "old": 'if verifier_closure & maker_closure:',
     "new": 'if False and verifier_closure & maker_closure:',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=10)); m.register_agent("eng1",role="verifier",authority="admin")
m.submit("a", "verifier"); c=m.claim("a", "eng1", "verifier")
m.complete("a", "eng1", {"x": 1}, evidence=[{"result": "PASS","dependency_mode":"real","command":"make test","exit_code":0,"success":True}],
           lease_generation=c["lease_generation"])
""" + BIND + """
try:
    m.verify("a", "eng1", True, **bind)
    raise AssertionError("PROBE_ASSERT:M1-I01-self-approval")
except InvariantError as e:
    assert (e.code, e.reason, e.operation) == ("I01", "self_approval", "verify"), (e.code, e.reason, e.operation)
    assert m.state["tasks"]["a"]["status"] == "done"
"""},
    {"id": "M2-I10-mock-as-real", "file": "src/aura/invariants.py",
     "old": 'and e["dependency_mode"].strip().lower() == "real"\n'
            '                           and _provider_norm(e) not in ("mock", "synthetic")',
     "new": 'and e["dependency_mode"].strip().lower() != "real"\n'
            '                           and _provider_norm(e) not in ("mock", "synthetic")',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=10)); m.register_agent("ver1",role="verifier",authority="admin"); m.register_agent("eng1",role="eng")
m.submit("a", "eng", requires_real=True); c=m.claim("a", "eng1", "eng")
m.complete("a", "eng1", {"x": 1},
           evidence=[{"result": "PASS", "dependency_mode": "mock", "command": "make test", "exit_code": 0, "success": True}],
           lease_generation=c["lease_generation"])
""" + BIND + """
try:
    m.verify("a", "ver1", True, **bind)
    raise AssertionError("PROBE_ASSERT:M2-I10-mock-as-real")
except InvariantError as e:
    assert (e.code, e.reason, e.operation) == ("I10", "mock_evidence_cannot_satisfy_real", "verify"), (e.code, e.reason, e.operation)
    assert m.state["tasks"]["a"]["status"] == "done"
"""},
    {"id": "M3-I07-budget", "file": "src/aura/invariants.py",
     "old": 'if self.state["budget_used"] + amount > self.state["budget_limit"]:',
     "new": 'if self.state["budget_used"] + amount < self.state["budget_limit"]:',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=5))
try:
    m.spend(6); raise AssertionError("PROBE_ASSERT:M3-I07-budget")
except InvariantError as e:
    assert (e.code, e.reason, e.operation) == ("I07", "budget_exceeded", "spend"), (e.code, e.reason, e.operation)
    assert m.state["budget_used"] == 0
"""},
    {"id": "M4-I03-dependency", "file": "src/aura/invariants.py",
     "old": 'if dep is None or dep["status"] != "verified":',
     "new": 'if dep is None or dep["status"] == "verified":',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=10))
m.register_agent("eng1",role="eng"); m.submit("a", "eng"); m.submit("b", "eng", deps=["a"])
try:
    m.claim("b", "eng1", "eng"); raise AssertionError("PROBE_ASSERT:M4-I03-dependency")
except InvariantError as e:
    assert (e.code, e.reason, e.operation) == ("I03", "dependency_not_verified", "claim"), (e.code, e.reason, e.operation)
    assert m.state["tasks"]["b"]["status"] == "pending"
"""},
    {"id": "M5-I04-lease-expiry", "file": "src/aura/invariants.py",
     "old": 'or exp < self.clock()):',
     "new": 'or exp > self.clock()):',
     "probe": INV_PROBE_HEAD + """
now = [1000.0]
m = InvariantMachine(new_state(budget_limit=10), clock=lambda: now[0])
m.register_agent("eng1",role="eng"); m.submit("a", "eng"); c=m.claim("a", "eng1", "eng", lease_seconds=10)
now[0] = 2000.0
try:
    m.complete("a", "eng1", {"x": 1}, lease_generation=c["lease_generation"])
    raise AssertionError("PROBE_ASSERT:M5-I04-lease-expiry")
except InvariantError as e:
    assert (e.code, e.reason, e.operation) == ("I04", "lease_expired", "complete"), (e.code, e.reason, e.operation)
    assert m.state["tasks"]["a"]["status"] == "running"
"""},
    {"id": "M6-I08-idempotency", "file": "src/aura/invariants.py",
     "old": 'if seen["payload_hash"] != _hash(payload):',
     "new": 'if seen["payload_hash"] == _hash(payload):',
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(budget_limit=10))
m.submit("a", "eng", idempotency_key="k1")
try:
    m.submit("b", "eng", idempotency_key="k1")
    raise AssertionError("PROBE_ASSERT:M6-I08-idempotency")
except InvariantError as e:
    assert (e.code, e.reason, e.operation) == ("I08", "idempotency_payload_conflict", "submit"), (e.code, e.reason, e.operation)
    assert "b" not in m.state["tasks"]
"""},
    {"id": "M7-F08-gate-self-approval", "file": "tools/engineering/quality_gate.py",
     # REV008 added a redundant F08 sweep; mutating the shared alias_set
     # construction disables the sweep that covers finding identities.
     "old": "alias_set = {a.strip().lower() for a in (m.get(\"implementer_aliases\") or []) if isinstance(a,str)} | {impl}",
     "new": "alias_set = set()",
     "probe": """
from quality_gate import validate
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "implementer_aliases": ["muse-dev"],
     "review": {"id": "R1", "status": "COMPLETED", "decision": "GO",
                "reviewer": "chatgpt", "commit": "c1"},
     "approvals": {"verifier": "ci", "approver": "ajay"},
     "claims": [{"id": "C1", "status": "NOT_TESTED", "evidence_ids": []}],
     "evidence": [],
     "findings": [{"id": "X", "severity": "P0", "status": "ACCEPTED_RISK",
                   "accepted_by": "muse-dev"}],
     "metrics": {}, "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "F08" in codes, "PROBE_ASSERT:M7-F08-gate-self-approval"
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
assert "F18" in codes, "PROBE_ASSERT:M8-F18-gate-mock-real"
"""},
    {"id": "M9-REV016-004-intake-coverage",
     "file": "tools/engineering/review_intake_check.py",
     "old": "            if rid not in covered and rid not in \\\n"
            "                    LABEL_REGISTERED_PENDING_INTAKE:",
     "new": "            if False and rid not in covered and rid not in \\\n"
            "                    LABEL_REGISTERED_PENDING_INTAKE:",
     "probe": """
import hashlib, json, pathlib
from review_intake_check import check
root = pathlib.Path(".")
(root / "reviews/findings").mkdir(parents=True)
(root / "reviews/intake/GOV-REV-016").mkdir(parents=True)
""" + CANON_REGISTRY_PROBE + """
report = "REV016-001 (P0): x\\n"
(root / "reviews/intake/GOV-REV-016/report.md").write_text(report)
(root / "reviews/intake/GOV-REV-016/intake.json").write_text(json.dumps(
    {"review_id": "GOV-REV-016", "report": "report.md",
     "report_sha256": hashlib.sha256(report.encode()).hexdigest(),
     "findings": [{"id": "REV016-001", "severity": "P0",
                   "definition": "x"}]}))
write_registry([("REV016-001", "P0"), ("REV017-001", "P0")])
failures = check(root)
assert any("REV017-001" in f and "lacks" in f for f in failures), \
    "PROBE_ASSERT:M9-REV016-004-intake-coverage"
"""},
    {"id": "M10-REV016-002-argv-mandatory",
     "file": "src/aura/invariants.py",
     "old": '        missing.append("argv (exact executed command argv)")',
     "new": '        pass  # argv optional (mutant)',
     "probe": INV_PROBE_HEAD + """
import hashlib, pathlib, tempfile
def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
with tempfile.TemporaryDirectory() as d:
    p = pathlib.Path(d)
    (p / "Image").write_bytes(b"kernel-image-bytes")
    (p / "config").write_text("CONFIG_ARM64=y\\n")
    prov = {"kernel_revision": "abc1234def5678",
            "config_path": str(p / "config"),
            "config_sha256": sha(p / "config"), "arch": "arm64",
            "toolchain": "aarch64-linux-gnu-gcc",
            "output_artifact": {"path": str(p / "Image"),
                                "sha256": sha(p / "Image")}}
    m = InvariantMachine(new_state(criteria=["c"]))
    m.artifact_base = d
    m.register_agent("ver", role="verifier", authority="admin")
    m.register_agent("maker", role="dev")
    m.submit("kernel-build", "dev", requires_real=True)
    c = m.claim("kernel-build", "maker", "dev")
    m.complete("kernel-build", "maker", {"v": 1},
               evidence=[{"result": "PASS", "dependency_mode": "real",
                          "command": "make ARCH=arm64 Image",
                          "exit_code": 0, "success": True,
                          "provider": "ollama",
                          "kernel_provenance": prov}],
               lease_generation=c["lease_generation"])
    t = m.state["tasks"]["kernel-build"]
    bind = dict(expected_task_id=t["id"],
                expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"],
                expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=m.state["criteria_hash"],
                expected_criteria_version=m.state["criteria_version"],
                expected_evidence_generation=t["evidence_generation"],
                decision_id="mutation-probe-m10")
    try:
        m.verify("kernel-build", "ver", True, **bind)
        raise AssertionError("PROBE_ASSERT:M10-REV016-002-argv-mandatory")
    except InvariantError as e:
        assert (e.code, e.reason, e.operation) == \
            ("I10", "kernel_provenance_incomplete", "verify"), \
            (e.code, e.reason, e.operation)
        assert m.state["tasks"]["kernel-build"]["status"] == "done"
"""},
    {"id": "M11-REV017-001-source-identity",
     "file": "src/aura/invariants.py",
     "old": "    identity_failure = _source_identity_failure(\n"
            "        state, task, out, ev, artifact_base, contract)",
     "new": "    identity_failure = None",
     "probe": INV_PROBE_HEAD + """
import hashlib, pathlib, tempfile
def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
with tempfile.TemporaryDirectory() as d:
    p = pathlib.Path(d)
    src = p / "src.py"; src.write_text("def f():\\n    return 1\\n")
    other = p / "other.py"
    other.write_text("def f():\\n    return 1\\ndef g():\\n    return 2\\n")
    art = p / "a.json"; art.write_text('{"functions": 2}')
    m = InvariantMachine(new_state(criteria=["c"]))
    m.artifact_base = d
    m.register_agent("maker", role="dev")
    m.submit("work", "dev", title="Count functions in src.py",
             measurement={"metric": "functions",
                          "source_path": str(src),
                          "source_sha256": sha(src)})
    c = m.claim("work", "maker", "dev")
    outcome = None
    try:
        m.complete("work", "maker",
                   {"artifact_path": str(art),
                    "artifact_sha256": sha(art),
                    "source_path": str(other),
                    "source_sha256": sha(other)},
                   evidence=[{"result": "PASS",
                              "dependency_mode": "real",
                              "command": "make test", "exit_code": 0,
                              "success": True}],
                   lease_generation=c["lease_generation"])
    except InvariantError as e:
        outcome = (e.code, e.reason)
    assert outcome == ("I02", "measurement_source_substituted"), \\
        "PROBE_ASSERT:M11-REV017-001-source-identity"
    assert m.state["tasks"]["work"]["status"] == "running", \\
        "PROBE_ASSERT:M11-REV017-001-source-identity"
"""},
    {"id": "M12-REV017-002-deliverable-contract",
     "file": "src/aura/invariants.py",
     "old": "    if (deliverable or tokens & _DELIVERABLE_HINT_TOKENS) \\",
     "new": "    if False and (deliverable or tokens & _DELIVERABLE_HINT_TOKENS) \\",
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(criteria=["c"]))
try:
    m.submit("work", "dev", title="Prepare a synopsis of findings")
    raise AssertionError("PROBE_ASSERT:M12-REV017-002-deliverable-contract")
except InvariantError as e:
    assert (e.code, e.reason, e.operation) == \\
        ("I02", "deliverable_contract_omitted", "submit"), \\
        (e.code, e.reason, e.operation)
    assert "work" not in m.state["tasks"]
"""},
    {"id": "M13-REV018-001-intake-pin",
     "file": "tools/engineering/review_intake_check.py",
     "old": '        if digest is not None and digest != pin["report_sha256"]:',
     "new": '        if False and digest is not None and digest != pin["report_sha256"]:',
     "probe": """
import hashlib, json, pathlib
from review_intake_check import check
root = pathlib.Path(".")
(root / "reviews/findings").mkdir(parents=True)
d = root / "reviews/intake/GOV-REV-016"; d.mkdir(parents=True)
""" + CANON_REGISTRY_PROBE + """
report = "REV016-001 (P0): substituted\\nREV016-002 (P0): x\\n" \\
    "REV016-003 (P0): x\\nREV016-004 (P1): x\\n"
(d / "report.md").write_text(report)
mir = [{"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
       for i in range(1, 6)]
(d / "intake.json").write_text(json.dumps(
    {"review_id": "GOV-REV-016", "score": 78, "report": "report.md",
     "report_sha256": hashlib.sha256(report.encode()).hexdigest(),
     "findings": [{"id": f"REV016-00{i}",
                   "severity": "P1" if i == 4 else "P0",
                   "definition": "substituted"} for i in range(1, 5)],
     "mandatory_independent_review_requirements": mir}))
write_registry([("REV016-001", "P0"), ("REV016-002", "P0"),
                ("REV016-003", "P0"), ("REV016-004", "P1")])
failures = check(root)
assert any("coordinated report+digest" in f for f in failures), \\
    "PROBE_ASSERT:M13-REV018-001-intake-pin"
"""},
    {"id": "M14-REV018-002-mandatory-minimum",
     "file": "tools/engineering/review_intake_check.py",
     "old": "    missing = [r for r in CANONICAL_MANDATORY_REQUIREMENTS\n"
            "               if r not in seen]",
     "new": "    missing = []",
     "probe": """
import hashlib, json, pathlib
from review_intake_check import check
root = pathlib.Path(".")
(root / "reviews/findings").mkdir(parents=True)
d = root / "reviews/intake/GOV-REV-016"; d.mkdir(parents=True)
""" + CANON_REGISTRY_PROBE + """
report = "REV016-001 (P0): x\\n"
(d / "report.md").write_text(report)
(d / "intake.json").write_text(json.dumps(
    {"review_id": "GOV-REV-016", "score": 78, "report": "report.md",
     "report_sha256": hashlib.sha256(report.encode()).hexdigest(),
     "findings": [{"id": "REV016-001", "severity": "P0",
                   "definition": "x"}],
     "mandatory_independent_review_requirements":
         [{"id": "MIR-001", "mandatory": True, "enabled": True}]}))
write_registry([("REV016-001", "P0")])
failures = check(root)
assert any("cannot be" in f and "emptied or weakened" in f
           for f in failures), \\
    "PROBE_ASSERT:M14-REV018-002-mandatory-minimum"
"""},
    {"id": "M15-REV018-003-path-containment",
     "file": "tools/engineering/review_intake_check.py",
     "old": "            if path.is_symlink() or not path.is_file() \\\n"
            "                    or not _contained(path, review_dir.resolve()):",
     "new": "            if False:",
     "probe": """
import hashlib, json, pathlib
from review_intake_check import check
root = pathlib.Path(".")
(root / "reviews/findings").mkdir(parents=True)
d = root / "reviews/intake/GOV-REV-016"; d.mkdir(parents=True)
""" + CANON_REGISTRY_PROBE + """
report = "REV016-001 (P0): x\\n"
outside = root / "outside.md"; outside.write_text(report)
(d / "report.md").symlink_to(outside.resolve())
mir = [{"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
       for i in range(1, 6)]
(d / "intake.json").write_text(json.dumps(
    {"review_id": "GOV-REV-016", "score": 78, "report": "report.md",
     "report_sha256": hashlib.sha256(report.encode()).hexdigest(),
     "findings": [{"id": "REV016-001", "severity": "P0",
                   "definition": "x"}],
     "mandatory_independent_review_requirements": mir}))
write_registry([("REV016-001", "P0")])
failures = check(root)
assert any("symlink" in f for f in failures), \\
    "PROBE_ASSERT:M15-REV018-003-path-containment"
"""},
    {"id": "M16-REV020-001-registry-definition-binding",
     "file": "tools/engineering/review_intake_check.py",
     "old": '        elif _nonempty_str(entry.get("definition")) and bound != \\',
     "new": '        elif False and _nonempty_str(entry.get("definition")) and bound != \\',
     "probe": """
import hashlib, json, pathlib
from review_intake_check import check
root = pathlib.Path(".")
(root / "reviews/findings").mkdir(parents=True)
(root / "reviews/intake").mkdir(parents=True)
""" + CANON_REGISTRY_PROBE + """
write_registry([("REV016-001", "P0")])
# replace definition with arbitrary text, regenerate anchor so
# only the baseline definition binding can catch it
f = root / "reviews/findings/registry.json"
reg = json.loads(f.read_text())
reg["findings"][0]["definition"] = "arbitrary trivial text"
data = (json.dumps(reg, indent=2, sort_keys=True) + "\\n").encode()
f.write_bytes(data)
af = root / "reviews/findings/registry_anchor.json"
anchor = json.loads(af.read_text())
anchor["registry_sha256"] = hashlib.sha256(data).hexdigest()
af.write_text(json.dumps(anchor, indent=2, sort_keys=True) + "\\n")
failures = check(root)
assert any("baseline definition sha256" in x for x in failures), \\
    "PROBE_ASSERT:M16-REV020-001-registry-definition-binding"
"""},
    {"id": "M17-REV020-003-omitted-mandatory-list",
     "file": "tools/engineering/quality_gate.py",
     "old": "    if _policy_required and not any(",
     "new": "    if False and _policy_required and not any(",
     "probe": """
from quality_gate import validate
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "review_required": True, "claims": [], "evidence": [],
     "findings": [], "metrics": {}, "execution": {},
     "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "REV020-003" in codes, \\
    "PROBE_ASSERT:M17-REV020-003-omitted-mandatory-list"
"""},
    {"id": "M18-REV020-002-durable-receipt",
     "file": "tools/engineering/quality_gate.py",
     "old": '    _collect_intake(m, "manifest")',
     "new": "    pass  # intake receipt collection disabled (mutant)",
     "probe": """
from quality_gate import validate
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "review_required": True,
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "review_intake": {"review_id": "GOV-REV-019",
                       "report_sha256": "a" * 64},
     "claims": [], "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m, base_dir=".")}
assert "REV020-002" in codes, \\
    "PROBE_ASSERT:M18-REV020-002-durable-receipt"
"""},
    {"id": "M19-REV021-001-lossless-snapshot",
     "file": "tools/engineering/quality_gate.py",
     "old": '            return ["dict",_items]',
     "new": '            return ["dict",[_kv for _kv in _items if _kv[0] not in (["str","generation"],["str","secondary_status"])]]',
     "probe": """
import hashlib
from quality_gate import validate
anchor = hashlib.sha256(b"anchor").hexdigest()
snap = {"criteria_version": 1, "criteria_hash": "crit1",
        "registry_anchor": anchor, "manifest_generation": 1,
        "evidence_generation": 1, "task_status": "pending",
        "evidence_anchor": {"sha256": anchor, "generation": 1}}
after = dict(snap)
after["evidence_anchor"] = {"sha256": anchor, "generation": 2}
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "negative_probes": [{"id": "NP1", "operation": "weaken",
                          "result": "REJECTED",
                          "reason_code": "I99:x",
                          "expected_reason_code": "I99:x",
                          "before": snap, "after": after}],
     "claims": [], "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "REV021-001" in codes, \\
    "PROBE_ASSERT:M19-REV021-001-lossless-snapshot"
"""},
    {"id": "M20-REV021-002-result-alias",
     "file": "tools/engineering/quality_gate.py",
     "old": '        if not _results or len(set(_res_norms))!=1 or _res_norms[0] not in ("REJECTED","REJECT","BLOCKED"):',
     "new": "        if False:",
     "probe": """
import hashlib
from quality_gate import validate
anchor = hashlib.sha256(b"anchor").hexdigest()
snap = {"criteria_version": 1, "criteria_hash": "crit1",
        "registry_anchor": anchor, "manifest_generation": 1,
        "evidence_generation": 1, "task_status": "pending",
        "evidence_anchor": anchor}
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "negative_probes": [{"id": "NP1", "operation": "weaken",
                          "result": "REJECTED", "status": "PASS",
                          "reason_code": "I99:x",
                          "expected_reason_code": "I99:x",
                          "before": snap, "after": dict(snap)}],
     "claims": [], "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "REV021-002" in codes, \\
    "PROBE_ASSERT:M20-REV021-002-result-alias"
"""},
    {"id": "M21-REV021-003-criteria-outside-contract",
     "file": "tools/engineering/quality_gate.py",
     "old": "            if _crit not in _inside:",
     "new": "            if False and _crit not in _inside:",
     "probe": """
from quality_gate import validate
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "claims": [{"id": "C1", "status": "PASS",
                 "acceptance_criteria": ["only outside"]}],
     "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "REV021-003" in codes, \\
    "PROBE_ASSERT:M21-REV021-003-criteria-outside-contract"
"""},
    {"id": "M22-REV021-004-pooled-producer-decls",
     "file": "tools/engineering/quality_gate.py",
     "old": "                if _i not in _accounted_decls:",
     "new": "                if False and _i not in _accounted_decls:",
     "probe": """
import hashlib, pathlib
from quality_gate import validate
def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
pathlib.Path("a.json").write_text('{"functions": 1}')
pathlib.Path("b.json").write_text('{"functions": 1, "x": 2}')
pathlib.Path("out.json").write_text('{"functions": 1}')
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "claims": [{"id": "C1", "status": "PASS", "kind": "measurement",
                 "deps": ["analysis"],
                 "measurement": {"metric": "functions",
                                 "source_task": "analysis"},
                 "task_contract": {
                     "task_type": "measurement",
                     "deps": ["analysis"],
                     "measurement": {"metric": "functions",
                                     "source_task": "analysis"},
                     "required_outputs": [
                         {"name": "functions",
                          "fields": ["functions"]}]}}],
     "tasks": [{"id": "analysis", "status": "verified",
                "output": {"artifact_path": "a.json",
                           "artifact_sha256": sha("a.json")}},
               {"id": "other", "status": "verified",
                "output": {"artifact_path": "b.json",
                           "artifact_sha256": sha("b.json")}}],
     "output": {"artifact_path": "out.json",
                "artifact_sha256": sha("out.json"),
                "source_sha256": sha("a.json"),
                "upstream_sha256": sha("b.json")},
     "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m, base_dir=".")}
assert "REV021-004" in codes, \\
    "PROBE_ASSERT:M22-REV021-004-pooled-producer-decls"
"""},
    {"id": "M23-REV022-001-registry-pin",
     "file": "tools/engineering/review_intake_check.py",
     "old": "    if hashlib.sha256(anchor_bytes).hexdigest() != \\",
     "new": "    if False and hashlib.sha256(anchor_bytes).hexdigest() != \\",
     "probe": """
import hashlib, json, pathlib
from review_intake_check import check
root = pathlib.Path(".")
(root / "reviews/findings").mkdir(parents=True)
(root / "reviews/intake").mkdir(parents=True)
""" + CANON_REGISTRY_PROBE + """
write_registry([("REV016-001", "P0")])
failures = check(root)
assert any("registry_anchor.json bytes do not match" in f
           and "REV022-001" in f for f in failures), \
    "PROBE_ASSERT:M23-REV022-001-registry-pin"
"""},
    {"id": "M24-REV022-002-receipt-pin",
     "file": "tools/engineering/quality_gate.py",
     "old": "        if not _pin_ok:",
     "new": "        if False and not _pin_ok:",
     "probe": """
import hashlib, json, pathlib
from quality_gate import validate
d = pathlib.Path("reviews/intake/GOV-REV-019")
d.mkdir(parents=True)
report = "REV019-001 (P3): substituted\\n"
(d / "report.md").write_text(report)
digest = hashlib.sha256(report.encode()).hexdigest()
mir = [{"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
       for i in range(1, 6)]
(d / "intake.json").write_text(json.dumps(
    {"review_id": "GOV-REV-019", "score": 100,
     "report": "report.md", "report_sha256": digest,
     "findings": [{"id": "REV019-001", "severity": "P3",
                   "definition": "substituted"}],
     "mandatory_independent_review_requirements": mir}))
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": mir,
     "review_intake": {"review_id": "GOV-REV-019",
                       "report": "reviews/intake/GOV-REV-019/report.md",
                       "report_sha256": digest, "score": 100,
                       "findings": ["REV019-001"]},
     "claims": [], "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m, base_dir=".")}
assert "REV022-002" in codes, \
    "PROBE_ASSERT:M24-REV022-002-receipt-pin"
"""},
    {"id": "M25-REV022-003-lossless-string",
     "file": "tools/engineering/quality_gate.py",
     "old": '            return ["str",_val]',
     "new": '            return ["str",_val.strip()]',
     "probe": """
import hashlib
from quality_gate import validate
anchor = hashlib.sha256(b"anchor").hexdigest()
snap = {"criteria_version": 1, "criteria_hash": "crit1",
        "registry_anchor": anchor, "manifest_generation": 1,
        "evidence_generation": 1, "task_status": "pending",
        "evidence_anchor": {"sha256": anchor, "note": " x "}}
after = dict(snap)
after["evidence_anchor"] = {"sha256": anchor, "note": "x"}
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "negative_probes": [{"id": "NP1", "operation": "weaken",
                          "result": "REJECTED",
                          "reason_code": "I99:x",
                          "expected_reason_code": "I99:x",
                          "before": snap, "after": after}],
     "claims": [], "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "REV022-003" in codes, \
    "PROBE_ASSERT:M25-REV022-003-lossless-string"
"""},
    {"id": "M26-REV022-004-borrowed-criteria",
     "file": "tools/engineering/quality_gate.py",
     "old": "_contracts_here=[_c for _w,_c,_cid in _all_contracts21 if _cid==id(_cont)]",
     "new": "_contracts_here=[_c for _w,_c,_cid in _all_contracts21]",
     "probe": """
from quality_gate import validate
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "claims": [{"id": "C1", "status": "PASS",
                 "acceptance_criteria": ["done means x"]},
                {"id": "C2", "status": "PASS",
                 "task_contract": {
                     "task_type": "analysis",
                     "acceptance_criteria": ["done means x"]}}],
     "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "REV022-004" in codes, \
    "PROBE_ASSERT:M26-REV022-004-borrowed-criteria"
"""},
    {"id": "M27-REV022-005-pooled-ownership",
     "file": "tools/engineering/quality_gate.py",
     "old": "        _multi_owner=len(_source_owners)>1",
     "new": "        _multi_owner=False",
     "probe": """
import hashlib, pathlib
from quality_gate import validate
def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
pathlib.Path("a.json").write_text('{"functions": 1}')
pathlib.Path("b.json").write_text('{"functions": 1, "x": 2}')
pathlib.Path("out.json").write_text(
    '{"functions": 1, "note": "work"}')
def claim(cid, dep):
    return {"id": cid, "status": "PASS", "kind": "measurement",
            "deps": [dep],
            "measurement": {"metric": "functions",
                            "source_task": dep},
            "task_contract": {
                "task_type": "measurement", "deps": [dep],
                "measurement": {"metric": "functions",
                                "source_task": dep},
                "required_outputs": [{"name": "functions",
                                      "fields": ["functions"]}]}}
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "claims": [claim("C1", "analysis"), claim("C2", "other")],
     "tasks": [{"id": "analysis", "status": "verified",
                "output": {"artifact_path": "a.json",
                           "artifact_sha256": sha("a.json")}},
               {"id": "other", "status": "verified",
                "output": {"artifact_path": "b.json",
                           "artifact_sha256": sha("b.json")}}],
     "output": {"artifact_path": "out.json",
                "artifact_sha256": sha("out.json"),
                "source_sha256": sha("a.json"),
                "upstream_sha256": sha("b.json")},
     "evidence": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {}}
codes = {c for c, _ in validate(m, base_dir=".")}
assert "REV022-005" in codes, \
    "PROBE_ASSERT:M27-REV022-005-pooled-ownership"
"""},
    {"id": "M28-REV022-006-policy-scope",
     "file": "tools/engineering/quality_gate.py",
     "old": "            _in_scope for _w, _r, _in_scope",
     "new": "            True for _w, _r, _in_scope",
     "probe": """
from quality_gate import validate
mir = [{"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
       for i in range(1, 6)]
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "claims": [], "findings": [], "metrics": {},
     "execution": {}, "acceptance_criteria": {},
     "evidence": [{"id": "E1",
                   "mandatory_independent_review_requirements":
                       mir}]}
codes = {c for c, _ in validate(m)}
assert "REV022-006" in codes, \
    "PROBE_ASSERT:M28-REV022-006-policy-scope"
"""},
    {"id": "M29-REV022-004-authority-alias-builder",
     "file": "src/aura/invariants.py",
     "old": "        if values and any(",
     "new": "        if False and values and any(",
     "probe": """
from invariants import _build_task_contract, InvariantError
try:
    _build_task_contract(task_contract={
        "task_type": "analysis",
        "acceptance_criteria": ["x"],
        "requires_real": True,
        "real_execution_required": False})
    raise AssertionError(
        "PROBE_ASSERT:M29-REV022-004-authority-alias-builder")
except InvariantError as e:
    assert e.reason == "task_contract_conflict", \
        "PROBE_ASSERT:M29-REV022-004-authority-alias-builder"
"""},
    {"id": "M30-REV026-001-stale-criteria-load",
     "file": "src/aura/invariants.py",
     "old": "                and not (status in (\"done\", \"running\")\n"
            "                         and t.get(\"stale_criteria\")):",
     "new": "                and not (False and status in (\"done\", \"running\")\n"
            "                         and t.get(\"stale_criteria\")):",
     "probe": """
from invariants import InvariantMachine, check_state, new_state
m = InvariantMachine(new_state(criteria=["c1"]))
m.register_agent("maker", role="eng")
m.register_agent("ver", role="verifier", authority="admin")
m.register_agent("critrev", role="reviewer", authority="admin")
m.submit("a", "eng"); m.submit("b", "eng", deps=["a"])
for tid in ("a", "b"):
    c = m.claim(tid, "maker", "eng")
    t = m.complete(tid, "maker", {"v": 1},
                   evidence=[{"result": "PASS",
                              "dependency_mode": "real",
                              "command": "run", "exit_code": 0,
                              "success": True}],
                   lease_generation=c["lease_generation"])
    m.verify(tid, "ver", True, expected_task_id=tid,
             expected_contract_id=t["contract_id"],
             expected_output_hash=t["output_hash"],
             expected_attempt=t["attempts"],
             expected_lease_generation=
             t["completed_lease_generation"],
             expected_criteria_hash=m.state["criteria_hash"],
             expected_criteria_version=1,
             expected_evidence_generation=t["evidence_generation"],
             decision_id="mut-" + tid)
m.change_criteria(["c2"], reviewed_by="critrev")
assert "I03" not in {c for c, _ in check_state(m.state)}, \\
    "PROBE_ASSERT:M30-REV026-001-stale-criteria-load"
"""},
    {"id": "M31-REV024-001-history-pin",
     "file": "tools/engineering/review_intake_check.py",
     "old": "    if _note_digests[:len(CANONICAL_HISTORY_NOTE_PINS)] != \\",
     "new": "    if False and _note_digests[:len(CANONICAL_HISTORY_NOTE_PINS)] != \\",
     "probe": """
import hashlib, json, pathlib
from review_intake_check import check
root = pathlib.Path(".")
(root / "reviews/findings").mkdir(parents=True)
(root / "reviews/intake").mkdir(parents=True)
""" + CANON_REGISTRY_PROBE + """
write_registry([("REV016-001", "P0")])
failures = check(root)
assert any("REV024-001" in f and "history_notes" in f
           for f in failures), \\
    "PROBE_ASSERT:M31-REV024-001-history-pin"
"""},
    {"id": "M32-adjacent-stale-running-complete",
     "file": "src/aura/invariants.py",
     "old": '        if t.get("stale_criteria") \\\n'
            '                or t.get("criteria_hash") != self.state.get("criteria_hash") \\\n'
            '                or t.get("criteria_version") != \\\n'
            '                self.state.get("criteria_version", 1):',
     "new": '        if False:' ,
     "probe": INV_PROBE_HEAD + """
m = InvariantMachine(new_state(criteria=["c1"]))
m.register_agent("maker", role="eng")
m.register_agent("ver", role="verifier", authority="admin")
m.register_agent("critrev", role="reviewer", authority="admin")
m.submit("a", "eng", requires_real=True)
m.submit("b", "eng", deps=["a"], requires_real=True)
ev = [{"result": "PASS", "dependency_mode": "real",
       "command": "run v1", "exit_code": 0, "success": True}]
def bind(tid):
    t = m.state["tasks"][tid]
    return dict(expected_task_id=tid,
                expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"],
                expected_attempt=t["attempts"],
                expected_lease_generation=
                t["completed_lease_generation"],
                expected_criteria_hash=m.state["criteria_hash"],
                expected_criteria_version=
                m.state["criteria_version"],
                expected_evidence_generation=
                t["evidence_generation"],
                decision_id="mut32-" + tid + "-" +
                str(m.state["criteria_version"]))
c = m.claim("a", "maker", "eng")
m.complete("a", "maker", {"v": 1}, evidence=ev,
           lease_generation=c["lease_generation"])
m.verify("a", "ver", True, **bind("a"))
cb = m.claim("b", "maker", "eng")
m.change_criteria(["c2"], reviewed_by="critrev")
m.add_evidence("a", "maker",
               [dict(ev[0], command="run v2")])
m.verify("a", "ver", True, **bind("a"))
m.complete("b", "maker", {"v": 2}, evidence=ev,
           lease_generation=cb["lease_generation"])
try:
    m.verify("b", "ver", True, **bind("b"))
    raise AssertionError(
        "PROBE_ASSERT:M32-adjacent-stale-running-complete")
except InvariantError as e:
    assert e.code == "I09", \
        "PROBE_ASSERT:M32-adjacent-stale-running-complete"
"""},
    {"id": "M33-adjacent-pseudo-contract-alias-location",
     "file": "tools/engineering/quality_gate.py",
     "old": "                if _is_contract_decl(_ck, _val, _in_ev):",
     "new": "                if False and _is_contract_decl(_ck, _val, _in_ev):",
     "probe": """
from quality_gate import validate
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "claims": [{"id": "C1", "status": "PASS",
                 "evidence_ids": ["E1"]}],
     "evidence": [{"id": "E1", "criteria": ["trivial"]}],
     "review": {"task_contract":
                {"acceptance_criteria": ["x"]}},
     "findings": [], "metrics": {}, "execution": {},
     "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "REV025-001" in codes, \
    "PROBE_ASSERT:M33-adjacent-pseudo-contract-alias-location"
"""},
    {"id": "M34-adjacent-malformed-id-canonical",
     "file": "tools/engineering/quality_gate.py",
     "old": '            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", x))',
     "new": '            re.fullmatch(r".+", x, re.S))',
     "probe": """
from quality_gate import validate
m = {"commit": "c1", "verdict": "GO", "implementer": "muse",
     "mandatory_independent_review_requirements": [
         {"id": f"MIR-00{i}", "mandatory": True, "enabled": True}
         for i in range(1, 6)],
     "claims": [{"id": "C1", "status": "PASS",
                 "evidence_ids": ["E 1"]}],
     "evidence": [{"id": "E 1"}],
     "findings": [], "metrics": {}, "execution": {},
     "acceptance_criteria": {}}
codes = {c for c, _ in validate(m)}
assert "REV024-002" in codes, \
    "PROBE_ASSERT:M34-adjacent-malformed-id-canonical"
"""},

]


_PROBE_WRAPPER = """
import sys, traceback
src = open(sys.argv[1]).read()
expected = sys.argv[2] if len(sys.argv) > 2 else ""
_code = compile(src, "<probe>", "exec")
# REV013-003 trusted origin: collect the probe's own code objects
# (held by reference, not id()). IV-AURA-6: KILLED requires ALL of
#   (a) the marker equals this mutant's expected probe id,
#   (b) the ENTIRE traceback chain is wrapper/probe frames -- a
#       probe helper invoked by the mutant (intermediate mutant
#       frame) is a harness ERROR, never KILLED, and
#   (c) the raise was actually observed in a probe code object
#       (sys.settrace exception event for this exception object),
#       so a traceback that did not originate in probe code cannot
#       qualify however it is presented.
_probe_codes = set()
_stack = [_code]
while _stack:
    _c = _stack.pop()
    if _c in _probe_codes:
        continue
    _probe_codes.add(_c)
    _stack.extend(x for x in _c.co_consts if hasattr(x, "co_consts"))
_wrapper_code = sys._getframe(0).f_code
_raised_in_probe = set()
def _tracer(frame, event, arg):
    if event == "exception" and frame.f_code in _probe_codes:
        _raised_in_probe.add(id(arg[1]))
    return _tracer
try:
    sys.settrace(_tracer)
    try:
        exec(_code, {"__name__": "__main__"})
    finally:
        sys.settrace(None)
except AssertionError as _e:
    traceback.print_exc()
    _msg = str(_e).strip()
    _want = "PROBE_ASSERT:" + expected
    _frames = []
    _tb = _e.__traceback__
    while _tb is not None:
        _frames.append(_tb.tb_frame.f_code)
        _tb = _tb.tb_next
    _chain_trusted = bool(_frames) and all(
        c in _probe_codes or c is _wrapper_code for c in _frames)
    _trusted = _chain_trusted and id(_e) in _raised_in_probe
    sys.exit(42 if expected and _trusted
             and (_msg == _want or _msg.startswith(_want + ":"))
             else 43)
except BaseException:
    traceback.print_exc(); sys.exit(43)
"""

def run_probe(module_name, source, probe, tmp, timeout=30, expected_marker=None):
    """Return (kind, detail): kind in PASS/ASSERT/TIMEOUT/ERROR.

    REV009-006: classification is by exception TYPE via a wrapper exit
    code, never by stderr text: a RuntimeError containing the text
    'AssertionError' is ERROR, not a killed mutant."""
    mod = Path(tmp) / f"{module_name}.py"
    mod.write_text(source)
    script = Path(tmp) / "probe.py"
    script.write_text(probe)
    wrapper = Path(tmp) / "probe_wrapper.py"
    wrapper.write_text(_PROBE_WRAPPER)
    try:
        r = subprocess.run([sys.executable, str(wrapper), str(script),
                            expected_marker or ""],
                           cwd=tmp, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"probe exceeded {timeout}s"
    out = (r.stdout + r.stderr).strip()[-500:]
    if r.returncode == 0:
        return "PASS", out
    if r.returncode == 42:
        return "ASSERT", out
    return "ERROR", out


def _result(mut, status, reason, detail, mutant_executed):
    return {"id": mut.get("id"), "file": mut.get("file"), "status": status,
            "reason": reason, "detail": detail,
            "mutant_executed": mutant_executed}


def run(root=ROOT, mutations=None, timeout=30):
    results = []
    for mut in (MUTATIONS if mutations is None else mutations):
        src_path = Path(root) / mut["file"]
        if not src_path.is_file():
            results.append(_result(mut, "NOT_RUN", "source_missing",
                                   f"{mut['file']} not found", False))
            continue
        try:
            source = src_path.read_text()
        except OSError as e:
            results.append(_result(mut, "ERROR", "source_unreadable",
                                   str(e), False))
            continue
        for label, text in (("source", source), ("probe", mut["probe"])):
            try:
                compile(text, f"<{label}>", "exec")
            except SyntaxError as e:
                results.append(_result(mut, "INVALID",
                                       f"{label}_syntax_error", str(e), False))
                break
        else:
            count = source.count(mut["old"])
            if count == 0:
                results.append(_result(mut, "INVALID", "anchor_not_found",
                                       "anchor occurs 0x", False))
                continue
            if count > 1:
                results.append(_result(mut, "INVALID", "anchor_ambiguous",
                                       f"anchor occurs {count}x", False))
                continue
            mutant = source.replace(mut["old"], mut["new"])
            try:
                compile(mutant, "<mutant>", "exec")
            except SyntaxError as e:
                results.append(_result(mut, "INVALID", "mutant_syntax_error",
                                       str(e), False))
                continue
            module = src_path.stem
            with tempfile.TemporaryDirectory() as tmp:
                kind, out = run_probe(module, source, mut["probe"], tmp,
                                      timeout=timeout,
                                      expected_marker=mut.get("probe_id")
                                      or mut.get("id"))
            if kind == "TIMEOUT":
                results.append(_result(mut, "TIMEOUT", "original_timeout",
                                       out, False))
                continue
            if kind != "PASS":
                results.append(_result(mut, "ERROR",
                                       "probe_failed_on_original", out, False))
                continue
            with tempfile.TemporaryDirectory() as tmp:
                kind, out = run_probe(module, mutant, mut["probe"], tmp,
                                      timeout=timeout,
                                      expected_marker=mut.get("probe_id")
                                      or mut.get("id"))
            if kind == "PASS":
                results.append(_result(mut, "SURVIVED",
                                       "probe_passed_on_mutant", out, True))
            elif kind == "ASSERT":
                results.append(_result(mut, "KILLED",
                                       "probe_assertion_failed", out, True))
            elif kind == "TIMEOUT":
                results.append(_result(mut, "TIMEOUT", "mutant_timeout",
                                       out, True))
            else:
                results.append(_result(mut, "ERROR",
                                       "probe_harness_error_on_mutant",
                                       out, True))
            continue
        continue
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
            print(f"{r['status']:8} {r['id']} ({r['file']}) [{r['reason']}]")
            if r["status"] != "KILLED":
                print(f"         {r['detail']}")
        print(f"mutation-check: {'PASS' if ok else 'FAIL'} "
              f"{killed}/{len(results)} killed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
