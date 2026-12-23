# Exact findings: REV019-001 REV019-002 REV019-003
"""GOV-EVIDENCE-019 exact REV019 regressions (GOV-REV-019, 79/100).

REV019-001 (P1) negative-probe qualification without established
rejection (missing result/reason/operation, NOT_TESTED,
contradictory rejected=True, state change outside tracked
fields).
REV019-002 (P0) immutable contract excludes critical acceptance
and authority fields: contract hash covered only
version/task_type/required_outputs/measurement; materially
different acceptance criteria produced the same normalised
contract, real-execution and mandatory human-approval
requirements were omitted, unknown qualification-critical
fields must fail closed, generic tasks without substantive
contracts were accepted.
REV019-003 (P0) wrong dependency can satisfy a source-task
contract: quality-gate predicate accepted any digest from the
aggregated dependency set; source_task not declared as a
dependency was accepted by the source-binding helper.
Each defect case has a positive control. REV020 definitions do
not exist yet; nothing here claims REV020 closure.
"""
import hashlib, pathlib, sys, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import (InvariantMachine, InvariantError,
                             _build_task_contract, _hash, new_state)
from aura.engine import Engine, EngineError
from quality_gate import validate
from test_quality_gate import good

EV = [{"result": "PASS", "dependency_mode": "real",
       "command": "make test", "exit_code": 0, "success": True}]
ANCHOR = hashlib.sha256(b"anchor").hexdigest()


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


class Rev019002ContractCoverage(unittest.TestCase):
    def test_acceptance_and_authority_bound_in_hash(self):
        c1 = _build_task_contract(task_contract={
            "task_type": "analysis",
            "acceptance_criteria": ["a"]})
        c2 = _build_task_contract(task_contract={
            "task_type": "analysis",
            "acceptance_criteria": ["b", "c"]})
        self.assertNotEqual(c1, c2)
        self.assertNotEqual(_hash(c1), _hash(c2))
        c3 = _build_task_contract(task_contract={
            "task_type": "analysis", "requires_real": True,
            "human_approval_required": True})
        self.assertTrue(c3["requires_real"])
        self.assertTrue(c3["human_approval_required"])
        self.assertNotEqual(_hash(c3), _hash(
            _build_task_contract(task_contract={
                "task_type": "analysis",
                "acceptance_criteria": ["a"]})))

    def test_unknown_and_generic_fail_closed(self):
        with self.assertRaises(InvariantError) as cm:
            _build_task_contract(task_contract={
                "task_type": "analysis", "min_coverage": 99})
        self.assertEqual(cm.exception.reason,
                         "task_contract_unknown_field")
        for contract in ({"task_type": "generic"},
                         {"task_type": "analysis"}):
            with self.assertRaises(InvariantError) as cm:
                _build_task_contract(task_contract=contract)
            self.assertEqual(cm.exception.reason,
                             "task_contract_not_substantive")
        with self.assertRaises(InvariantError):
            _build_task_contract(task_type="generic")
        # positive: substantive contract
        c = _build_task_contract(task_contract={
            "task_type": "generic",
            "acceptance_criteria": ["done means tested"]})
        self.assertEqual(c["acceptance_criteria"],
                         ["done means tested"])

    def test_engine_spec_acceptance_authority_mirrors(self):
        with tempfile.TemporaryDirectory() as d:
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            e.submit_workflow("w", [{
                "id": "work", "title": "Work", "role": "dev",
                "acceptance_criteria": ["real run passes"],
                "requires_real": True,
                "human_approval_required": True}])
            task = e.status()["tasks"]["w:work"]
            self.assertEqual(task["acceptance_criteria"],
                             ["real run passes"])
            self.assertTrue(task["requires_real"])
            self.assertTrue(task["human_approval_required"])
            self.assertEqual(
                task["task_contract"]["acceptance_criteria"],
                ["real run passes"])
            self.assertTrue(
                task["task_contract"]["requires_real"])
        # contradictory authority declarations fail closed
        with tempfile.TemporaryDirectory() as d:
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            with self.assertRaises(EngineError):
                e.submit_workflow("w", [{
                    "id": "work", "title": "Work", "role": "dev",
                    "requires_real": False,
                    "task_contract": {
                        "task_type": "analysis",
                        "acceptance_criteria": ["a"],
                        "requires_real": True}}])

    def test_acceptance_mirror_tamper_detected(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            src = p / "src.py"
            src.write_text("def f():\n    return 1\n")
            art = p / "a.json"; art.write_text('{"functions": 1}')
            m = InvariantMachine(new_state(criteria=["c"]))
            m.artifact_base = d
            m.register_agent("ver", role="verifier",
                             authority="admin")
            m.register_agent("maker", role="dev")
            m.submit("work", "dev", title="Count functions",
                     acceptance_criteria=["one function"],
                     measurement={"metric": "functions",
                                  "source_path": str(src),
                                  "source_sha256": sha(src)})
            c = m.claim("work", "maker", "dev")
            m.state["tasks"]["work"]["acceptance_criteria"] = \
                ["anything"]
            with self.assertRaises(InvariantError) as cm:
                m.complete("work", "maker",
                           {"artifact_path": str(art),
                            "artifact_sha256": sha(art),
                            "source_path": str(src),
                            "source_sha256": sha(src)},
                           evidence=EV,
                           lease_generation=c["lease_generation"])
            self.assertEqual(cm.exception.reason,
                             "task_contract_tampered")

    def test_gate_unknown_generic_authority(self):
        g = good(); g["task_contract"] = {"task_type": "generic"}
        self.assertIn("REV019-002",
                      {c for c, _ in validate(g)})
        g = good()
        g["task_contract"] = {
            "task_type": "analysis",
            "required_outputs": [{"name": "x"}],
            "min_coverage": 99}
        self.assertIn("REV019-002",
                      {c for c, _ in validate(g)})
        g = good()
        g["claims"][0]["requires_real"] = True
        g["task_contract"] = {
            "task_type": "analysis",
            "acceptance_criteria": ["a"],
            "requires_real": True}
        self.assertNotIn("REV019-002",
                         {c for c, _ in validate(g)})


class Rev019003WrongDependency(unittest.TestCase):
    def test_source_task_not_declared_dependency(self):
        with self.assertRaises(InvariantError):
            _build_task_contract(
                task_type="measurement", deps=(),
                measurement={"metric": "functions",
                             "source_task": "analysis"})
        # positive: declared dependency
        c = _build_task_contract(
            task_type="measurement", deps=["analysis"],
            measurement={"metric": "functions",
                         "source_task": "analysis"})
        self.assertEqual(c["deps"], ["analysis"])

    def _gate(self, d, source_digest, deps):
        p = pathlib.Path(d)
        a = p / "a.json"; a.write_text('{"functions": 1}')
        b = p / "b.json"; b.write_text('{"functions": 1, "x": 2}')
        out = p / "out.json"; out.write_text('{"functions": 1}')
        digests = {"a": sha(a), "b": sha(b),
                   "unknown": "c" * 64, "none": None}
        g = good()
        g["claims"][0].update(
            kind="measurement", deps=deps,
            measurement={"metric": "functions",
                         "source_task": "analysis"},
            task_contract={
                "task_type": "measurement", "deps": deps,
                "measurement": {"metric": "functions",
                                "source_task": "analysis"},
                "required_outputs": [
                    {"name": "functions",
                     "fields": ["functions"]}]})
        g["tasks"] = [
            {"id": "analysis", "status": "verified",
             "output": {"artifact_path": str(a),
                        "artifact_sha256": sha(a)}},
            {"id": "other", "status": "verified",
             "output": {"artifact_path": str(b),
                        "artifact_sha256": sha(b)}}]
        g["output"] = {"artifact_path": str(out),
                       "artifact_sha256": sha(out)}
        if digests[source_digest]:
            g["output"]["source_sha256"] = digests[source_digest]
        return {c for c, _ in validate(g, base_dir=d)}

    def test_gate_wrong_dependency_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            # digest from unrelated dependency B
            self.assertIn("REV019-003",
                          self._gate(d, "b", ["analysis"]))
            self.assertIn("REV019-003",
                          self._gate(d, "unknown", ["analysis"]))
            self.assertIn("REV019-003",
                          self._gate(d, "none", ["analysis"]))
            # source_task not declared as dependency
            self.assertIn("REV019-003", self._gate(d, "a", []))
            # positive control: correct dependency A
            codes = self._gate(d, "a", ["analysis"])
            self.assertNotIn("REV019-003", codes)
            self.assertNotIn("REV017-001", codes)


class Rev019001ProbeMirror(unittest.TestCase):
    def _manifest(self, **kw):
        snap = {"criteria_version": 1, "criteria_hash": "crit1",
                "registry_anchor": ANCHOR,
                "manifest_generation": 1,
                "evidence_generation": 1,
                "task_status": "pending",
                "evidence_anchor": ANCHOR}
        probe = {"id": "NP1", "operation": "weaken criteria",
                 "result": "REJECTED",
                 "reason_code": "I99:criteria-immutable",
                 "expected_reason_code": "I99:criteria-immutable",
                 "before": dict(snap), "after": dict(snap)}
        probe.update(kw)
        g = good(); g["negative_probes"] = [probe]
        return g

    def test_established_rejection_positive_and_defects(self):
        self.assertNotIn(
            "REV019-001",
            {c for c, _ in validate(self._manifest())})
        for kw in ({"result": None}, {"result": "NOT_TESTED"},
                   {"reason_code": None,
                    "expected_reason_code": None},
                   {"operation": None},
                   {"result": "PASS", "rejected": True}):
            self.assertIn(
                "REV019-001",
                {c for c, _ in validate(self._manifest(**kw))},
                repr(kw))
        g = self._manifest()
        g["negative_probes"][0]["after"]["task_status"] = \
            "verified"
        self.assertIn("REV019-001",
                      {c for c, _ in validate(g)})


if __name__ == "__main__":
    unittest.main()
