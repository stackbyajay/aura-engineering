# Labels: REV024-002 REV025-001 REV026-001 (adjacent probe)
"""Adversarial adjacent probe of the packet025 fixes.

OBS027: no definition exists in workspace/repos/registry/intake
(coordinator grep); none is invented here and closure is not
claimed. Failing-before evidence:
evidence/adjacent-probe-failing-before.txt (at a68c350).
Each defect has a positive control.
"""
import copy, pathlib, sys, tempfile, time
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from quality_gate import validate
from review_intake_check import check as intake_check
from test_quality_gate import good
from test_gov_evidence_026 import fresh, coordinated, PinPatch
from aura.engine import Engine, EngineError, acceptance_binding
from aura.invariants import (InvariantMachine, InvariantError,
                             new_state)

EV = [{"result": "PASS", "dependency_mode": "real",
       "command": "run v1", "exit_code": 0, "success": True}]


def codes(m, **kw):
    return {c for c, _ in validate(m, **kw)}


class EngineAdjacent(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        p = pathlib.Path(self.d.name)
        self.sp, self.ep = p / "s.json", p / "ev.jsonl"
        e = self.e = Engine(self.sp, self.ep)
        e.register_agent("maker", role="engineering")
        e.register_agent("ver", role="verifier", authority="admin")
        e.register_agent("critrev", role="reviewer",
                         authority="admin")
        e.submit_workflow("w", [
            {"id": "a", "title": "A", "role": "engineering",
             "requires_real": True},
            {"id": "b", "title": "B", "role": "engineering",
             "requires_real": True, "deps": ["a"]}])

    def tearDown(self):
        self.d.cleanup()

    def verify_task(self, e, tid, cmd="run v1"):
        c = e.claim(tid, "maker", "engineering")
        done = e.complete(tid, "maker", {"v": 1},
                          evidence=[dict(EV[0], command=cmd)],
                          lease_generation=c["lease_generation"])
        e.verify(tid, "ver", True, **acceptance_binding(done))
        return c

    def binding(self, e, tid):
        st = e.status(); t = st["tasks"][tid]
        b = acceptance_binding(t)
        b.update(expected_criteria_hash=st["criteria_hash"],
                 expected_criteria_version=st["criteria_version"],
                 expected_evidence_generation=
                 t["evidence_generation"])
        return b

    def reverify(self, e, tid, cmd="run v2"):
        e.add_evidence(tid, "maker", [dict(EV[0], command=cmd)])
        return e.verify(tid, "ver", True, **self.binding(e, tid))

    def test_running_stale_complete_cannot_borrow_criteria(self):
        e = self.e
        self.verify_task(e, "w:a")
        cb = e.claim("w:b", "maker", "engineering")
        e.change_criteria(["c2"], reviewed_by="critrev")
        e2 = Engine(self.sp, self.ep)  # restart, no brick
        self.reverify(e2, "w:a")
        done = e2.complete("w:b", "maker", {"v": 2}, evidence=EV,
                           lease_generation=cb["lease_generation"])
        self.assertTrue(done["stale_criteria"])
        # pre-change work + completion-stamped evidence alone
        # cannot verify under the new criteria
        with self.assertRaises(EngineError) as cm:
            e2.verify("w:b", "ver", True, **self.binding(e2, "w:b"))
        self.assertEqual(cm.exception.code, "I09")
        # positive control: fresh evidence recovers, restart ok
        self.assertEqual(
            self.reverify(e2, "w:b", cmd="run v2 fresh")["status"],
            "verified")
        self.assertTrue(Engine(self.sp, self.ep).chain_valid())

    def test_running_stale_compat_review_recovers(self):
        e = self.e
        self.verify_task(e, "w:a")
        cb = e.claim("w:b", "maker", "engineering")
        e.change_criteria(["c2"], reviewed_by="critrev")
        e2 = Engine(self.sp, self.ep)
        self.reverify(e2, "w:a")
        e2.complete("w:b", "maker", {"v": 2}, evidence=EV,
                    lease_generation=cb["lease_generation"])
        e2.compatibility_review("w:b", "critrev",
                                reason="output meets c2")
        self.assertEqual(
            e2.verify("w:b", "ver", True,
                      **self.binding(e2, "w:b"))["status"],
            "verified")

    def test_expired_stale_reclaim_fresh_attempt_verifies(self):
        e = self.e
        self.verify_task(e, "w:a")
        e.claim("w:b", "maker", "engineering", lease_seconds=0.05)
        time.sleep(0.08)
        e.change_criteria(["c2"], reviewed_by="critrev")
        e2 = Engine(self.sp, self.ep)
        t = e2.status()["tasks"]["w:b"]
        self.assertEqual((t["status"], t["stale_criteria"]),
                         ("ready", True))
        self.reverify(e2, "w:a")
        c = e2.claim("w:b", "maker", "engineering")
        self.assertFalse(c["stale_criteria"])  # fresh attempt
        done = e2.complete(
            "w:b", "maker", {"v": 2},
            evidence=[dict(EV[0], command="run fresh")],
            lease_generation=c["lease_generation"])
        self.assertEqual(
            e2.verify("w:b", "ver", True,
                      **acceptance_binding(done))["status"],
            "verified")

    def test_rejected_dependent_criteria_recovery(self):
        e = self.e
        self.verify_task(e, "w:a")
        c = e.claim("w:b", "maker", "engineering")
        done = e.complete("w:b", "maker", {"v": 1}, evidence=EV,
                          lease_generation=c["lease_generation"])
        e.verify("w:b", "ver", False, **acceptance_binding(done))
        e.change_criteria(["c2"], reviewed_by="critrev")
        e2 = Engine(self.sp, self.ep)  # restart loads
        with self.assertRaises(EngineError):  # dep not re-verified
            e2.claim("w:b", "maker", "engineering",
                     reassessment="new")
        self.reverify(e2, "w:a")
        c = e2.claim("w:b", "maker", "engineering",
                     reassessment="new2")
        done = e2.complete(
            "w:b", "maker", {"v": 2},
            evidence=[dict(EV[0], command="run fresh")],
            lease_generation=c["lease_generation"])
        self.assertEqual(
            e2.verify("w:b", "ver", True,
                      **acceptance_binding(done))["status"],
            "verified")

    def test_malformed_task_id_fails_closed_not_crash(self):
        e = self.e
        for bad in (["w:a"], {"x": 1}, 123, None, ""):
            for fn in (lambda: e.cancel(bad, "admin"),
                       lambda: e.claim(bad, "maker", "engineering"),
                       lambda: e.heartbeat(bad, "maker"),
                       lambda: e.complete(bad, "maker", {}),
                       lambda: e.add_evidence(bad, "maker", EV),
                       lambda: e.compatibility_review(
                           bad, "critrev", reason="x"),
                       lambda: e.verify(bad, "ver", True)):
                with self.assertRaises(EngineError):
                    fn()
        # positive control: admin cancel still works + restart
        self.assertEqual(e.cancel("w:b", "admin")["status"],
                         "cancelled")
        self.assertEqual(
            Engine(self.sp, self.ep).status()["tasks"]["w:b"]
            ["status"], "cancelled")

    def test_invariant_machine_running_stale_complete_blocked(self):
        m = InvariantMachine(new_state(criteria=["c1"]))
        m.register_agent("maker", role="eng")
        m.register_agent("ver", role="verifier", authority="admin")
        m.register_agent("critrev", role="reviewer",
                         authority="admin")
        m.submit("a", "eng", requires_real=True)
        m.submit("b", "eng", deps=["a"], requires_real=True)

        def bind(tid):
            t = m.state["tasks"][tid]
            b = acceptance_binding(t)
            b.update(expected_criteria_hash=
                     m.state["criteria_hash"],
                     expected_criteria_version=
                     m.state["criteria_version"],
                     expected_evidence_generation=
                     t["evidence_generation"])
            return b
        c = m.claim("a", "maker", "eng")
        m.complete("a", "maker", {"v": 1}, evidence=EV,
                   lease_generation=c["lease_generation"])
        m.verify("a", "ver", True, **bind("a"))
        cb = m.claim("b", "maker", "eng")
        m.change_criteria(["c2"], reviewed_by="critrev")
        m.add_evidence("a", "maker",
                       [dict(EV[0], command="run v2")])
        m.verify("a", "ver", True, **bind("a"))
        m.complete("b", "maker", {"v": 2}, evidence=EV,
                   lease_generation=cb["lease_generation"])
        with self.assertRaises(InvariantError) as cm:
            m.verify("b", "ver", True, **bind("b"))
        self.assertEqual(cm.exception.code, "I09")
        with self.assertRaises(InvariantError):
            m.cancel(["b"], agent_id="admin")


class GateAdjacent(unittest.TestCase):
    def test_pseudo_contract_aliases_and_locations(self):
        for key in ("criteria", "acceptance", "criteria_list",
                    "acceptance_criteria_list",
                    "acceptance_requirements", "measurement_spec",
                    "contract_spec", "output_requirements",
                    "deliverables", "requirements", "spec",
                    "task_specification", "acceptanceCriteriaList",
                    "custom_contract", "contract_terms"):
            m = good(); m["evidence"][0][key] = [{"x": 1}]
            self.assertIn("REV025-001", codes(m), key)
        for extra in ({"measurement": [{"metric": "functions"}]},
                      {"measurement": "functions from x.py"}):
            m = good(); m["evidence"][0].update(extra)
            self.assertIn("REV025-001", codes(m), extra)
        locations = [
            lambda m: m["review"].update(
                task_contract={"acceptance_criteria": ["x"]}),
            lambda m: m["approvals"].update(
                task_contract={"acceptance_criteria": ["x"]}),
            lambda m: m["execution"].update(
                task_contract={"acceptance_criteria": ["x"]}),
            lambda m: m["metrics"].update(
                task_contract={"acceptance_criteria": ["x"]}),
            lambda m: m.update(output={
                "task_contract": {"acceptance_criteria": ["x"]}}),
            lambda m: m["claims"][0].update(output={
                "task_contract": {"acceptance_criteria": ["x"]}}),
            lambda m: m["claims"][0].update(evidence_records=[
                {"task_contract": {"acceptance_criteria": ["x"]}}]),
            lambda m: m.update(evidence_records=[
                {"task_contract": {"acceptance_criteria": ["x"]}}]),
            lambda m: m.update(findings=[{
                "id": "F1", "severity": "P3", "status": "OPEN",
                "task_contract": {"acceptance_criteria": ["x"]}}]),
            lambda m: m["claims"][0].update(details={
                "criteria": ["x"]}),
        ]
        for fn in locations:
            m = good(); fn(m)
            self.assertIn("REV025-001", codes(m), m)
        # positive controls: legitimate container contract +
        # mirror, scalar measurement result, clean manifest
        m = good()
        m["claims"][0]["acceptance_criteria"] = ["done means x"]
        m["claims"][0]["task_contract"] = {
            "task_type": "analysis",
            "acceptance_criteria": ["done means x"]}
        self.assertNotIn("REV025-001", codes(m))
        m = good(); m["evidence"][0]["measurement"] = 42
        self.assertNotIn("REV025-001", codes(m))
        self.assertEqual(validate(good()), [])

    def test_malformed_id_variants(self):
        def mut(fn):
            m = good(); fn(m); return m
        cases = [
            mut(lambda m: (m["evidence"][0].update(id="E 1"),
                           m["claims"][0].update(
                               evidence_ids=["E 1", "E2"]))),
            mut(lambda m: (m["evidence"][0].update(id="E\t1"),
                           m["claims"][0].update(
                               evidence_ids=["E\t1", "E2"]))),
            mut(lambda m: m["evidence"].append(
                {**m["evidence"][0], "id": "Е1"})),  # Cyrillic
            mut(lambda m: (m["evidence"][0].update(id="E-1"),
                           m["claims"][0].update(
                               evidence_ids=["E-1", "E2"]),
                           m["evidence"].append(
                               {**m["evidence"][0], "id": "E_1"}))),
            mut(lambda m: m.update(findings=[{
                "id": "F1", "severity": "P1",
                "status": "VERIFIED_CLOSED",
                "resolution_evidence_ids": [" E1 ", "E1", "E1"]}])),
            mut(lambda m: m["claims"][0].update(
                decision_id=" decision-9 ")),
            mut(lambda m: (m["evidence"][0].update(
                               decision_id=" d1 "),
                           m["evidence"][1].update(
                               decision_id="d1"))),
            mut(lambda m: m.update(tasks=[{
                "id": "t1", "status": "verified", "deps": [],
                "decision_id": " d1 "}])),
            mut(lambda m: (m["evidence"][0].pop("id"),
                           m["evidence"][0].update(ID=" E1 "))),
            mut(lambda m: m["claims"][0].update(
                evidence_ids=["e1", "E2"])),
            mut(lambda m: m.update(tasks=[
                {"id": "t1", "status": "verified", "deps": []},
                {"id": "t2", "status": "verified",
                 "deps": "t1"}])),
            mut(lambda m: m["review"].update(id="R 1")),
            mut(lambda m: m["claims"][0].update(
                evidence_ids="E1")),
        ]
        for m in cases:
            self.assertIn("REV024-002", codes(m), m)
        self.assertEqual(validate(good()), [])  # positive control


class IntakeAdjacent(unittest.TestCase):
    def test_cross_list_duplicate_id_fails(self):
        def mut(r):
            x = copy.deepcopy([y for y in r["findings"]
                               if y["id"] == "REV026-001"][0])
            x.update(superseded_by="REV026-003",
                     superseded_reason="duplicate identity probe")
            r["superseded_history"].append(x)
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            pins = coordinated(p, mut)
            with PinPatch(pins):
                failures = intake_check(p)
            self.assertTrue(
                any("REV024-002" in f for f in failures), failures)
        self.assertEqual(intake_check(ROOT), [])  # positive


if __name__ == "__main__":
    unittest.main()
