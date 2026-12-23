import copy
import random
import uuid
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from aura.invariants import (InvariantError, InvariantMachine, check_state,
                             new_state)

PASS_EV = [{"result": "PASS", "dependency_mode": "real", "command": "make test", "exit_code": 0, "success": True}]
MOCK_EV = [{"result": "PASS", "dependency_mode": "mock", "command": "mock run", "exit_code": 0, "success": True}]


def machine(budget=100, criteria=("tests pass",)):
    now = [1000.0]
    m = InvariantMachine(new_state(budget_limit=budget, criteria=list(criteria)),
                         clock=lambda: now[0])
    for _r in ('ver1','checker','chatgpt'): m.register_agent(_r,role='verifier',authority="admin")
    m.register_agent('eng1',role='eng'); m.register_agent('eng2',role='eng')
    m.register_agent('maker',role='dev')
    return m, now


def bind(m, tid="a"):
    t = m.state["tasks"][tid]
    return dict(expected_task_id=t["id"], expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"],
                expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=m.state["criteria_hash"],
                expected_criteria_version=m.state["criteria_version"],
                expected_evidence_generation=t["evidence_generation"],
                decision_id=uuid.uuid4().hex)


def done_task(m, tid="a", maker="eng1", evidence=PASS_EV, **kw):
    m.submit(tid, "eng", **kw)
    c = m.claim(tid, maker, "eng")
    m.complete(tid, maker, {"x": 1}, evidence=evidence,
               lease_generation=c["lease_generation"])


class TestInvariants(unittest.TestCase):
    def test_i01_self_approval_and_alias(self):
        m, _ = machine()
        m.register_agent("eng1", aliases=["e-one"])
        done_task(m, maker="e-one")
        with self.assertRaises(InvariantError) as cm:
            m.verify("a", "ENG1", True, **bind(m, "a"))
        self.assertEqual(cm.exception.code, "I01")
        m.verify("a", "ver1", True, **bind(m, "a"))
        self.assertEqual(m.check(), [])

    def test_i02_verified_requires_passing_evidence(self):
        m, _ = machine()
        done_task(m, evidence=[])
        with self.assertRaises(InvariantError) as cm:
            m.verify("a", "ver1", True, **bind(m, "a"))
        self.assertEqual(cm.exception.code, "I02")
        # rejection without evidence is allowed (honest FAIL path)
        m.verify("a", "ver1", False, "no evidence", **bind(m, "a"))

    def test_i02_tampered_output_detected_by_audit(self):
        m, _ = machine()
        done_task(m)
        m.verify("a", "ver1", True, **bind(m, "a"))
        state = m.to_dict()
        state["tasks"]["a"]["output"] = {"x": 999}
        self.assertIn("I02", {c for c, _ in check_state(state, now=1000)})

    def test_i03_dependency_gate(self):
        m, _ = machine()
        m.submit("a", "eng")
        m.submit("b", "eng", deps=["a"])
        with self.assertRaises(InvariantError) as cm:
            m.claim("b", "eng1", "eng")
        self.assertEqual(cm.exception.code, "I03")
        c = m.claim("a", "eng1", "eng")
        m.complete("a", "eng1", {"x": 1}, evidence=PASS_EV,
                   lease_generation=c["lease_generation"])
        m.verify("a", "ver1", True, **bind(m, "a"))
        m.claim("b", "eng1", "eng")

    def test_i04_lease_expiry_and_reclaim(self):
        m, now = machine()
        m.submit("a", "eng")
        c = m.claim("a", "eng1", "eng", lease_seconds=10)
        now[0] += 11
        with self.assertRaises(InvariantError) as cm:
            m.complete("a", "eng1", {"x": 1}, evidence=PASS_EV,
                       lease_generation=c["lease_generation"])
        self.assertEqual(cm.exception.code, "I04")
        self.assertIn("I04", {c for c, _ in m.check()})
        c = m.claim("a", "eng2", "eng")  # reclaim expired lease
        with self.assertRaises(InvariantError):
            m.complete("a", "eng1", {"x": 1}, evidence=PASS_EV,
                       lease_generation=c["lease_generation"])  # not assignee
        m.complete("a", "eng2", {"x": 2}, evidence=PASS_EV,
                   lease_generation=c["lease_generation"])

    def test_i05_cancelled_terminal_stale_rejected(self):
        m, _ = machine()
        m.submit("a", "eng")
        m.claim("a", "eng1", "eng")
        m.cancel("a")
        for op in (lambda: m.claim("a", "eng1", "eng"),
                   lambda: m.complete("a", "eng1", {"x": 1}),
                   lambda: m.verify("a", "ver1", True, **bind(m, "a")),
                   lambda: m.cancel("a")):
            with self.assertRaises(InvariantError):
                op()
        self.assertEqual(m.check(), [])

    def test_i06_rejected_requires_reassessment_and_new_output(self):
        m, _ = machine()
        done_task(m)
        m.verify("a", "ver1", False, "bad", **bind(m, "a"))
        with self.assertRaises(InvariantError) as cm:
            m.claim("a", "eng1", "eng")
        self.assertEqual(cm.exception.code, "I06")
        c = m.claim("a", "eng1", "eng", reassessment="root cause: missing field")
        with self.assertRaises(InvariantError) as cm:
            m.complete("a", "eng1", {"x": 1}, evidence=PASS_EV,
                       lease_generation=c["lease_generation"])  # same output
        self.assertEqual(cm.exception.code, "I06")
        m.complete("a", "eng1", {"x": 2}, evidence=PASS_EV,
                   lease_generation=c["lease_generation"])
        m.verify("a", "ver1", True, **bind(m, "a"))

    def test_i07_budget_monotonic_survives_restart(self):
        m, _ = machine(budget=10)
        m.spend(4)
        m2 = InvariantMachine.from_dict(m.to_dict())  # restart
        self.assertEqual(m2.state["budget_used"], 4)
        with self.assertRaises(InvariantError) as cm:
            m2.spend(7)
        self.assertEqual(cm.exception.code, "I07")
        m2.spend(6)
        with self.assertRaises(InvariantError):
            m2.spend(-1)

    def test_i08_idempotency_noop_and_conflict(self):
        m, _ = machine()
        first = m.submit("a", "eng", idempotency_key="k1")
        again = m.submit("a", "eng", idempotency_key="k1")
        self.assertEqual(first["id"], again["id"])
        self.assertEqual(len(m.state["tasks"]), 1)
        with self.assertRaises(InvariantError) as cm:
            m.submit("b", "eng", idempotency_key="k1")
        self.assertEqual(cm.exception.code, "I08")
        # survives restart
        m2 = InvariantMachine.from_dict(m.to_dict())
        m2.submit("a", "eng", idempotency_key="k1")
        self.assertEqual(len(m2.state["tasks"]), 1)

    def test_i09_criteria_change_requires_review(self):
        m, _ = machine()
        self.assertEqual(m.change_criteria(["tests pass"]), 1)  # no-op
        with self.assertRaises(InvariantError) as cm:
            m.change_criteria(["tests pass or skipped"])
        self.assertEqual(cm.exception.code, "I09")
        self.assertEqual(
            m.change_criteria(["tests pass", "docs"], reviewed_by="chatgpt"), 2)
        # unreviewed tamper caught by audit
        state = m.to_dict()
        state["criteria"] = ["anything goes"]
        self.assertIn("I09", {c for c, _ in check_state(state, now=1000)})

    def test_i10_mock_never_real(self):
        m, _ = machine()
        done_task(m, evidence=MOCK_EV, requires_real=True)
        with self.assertRaises(InvariantError) as cm:
            m.verify("a", "ver1", True, **bind(m, "a"))
        self.assertEqual(cm.exception.code, "I10")
        m2, _ = machine()
        done_task(m2, evidence=MOCK_EV)  # mock fine when real not required
        m2.verify("a", "ver1", True, **bind(m2, "a"))


class TestPropertySequences(unittest.TestCase):
    def test_random_legal_and_illegal_ops_preserve_invariants(self):
        rng = random.Random(20261223)
        for trial in range(30):
            m, now = machine(budget=50)
            m.register_agent("eng1", aliases=["e-one"])
            ids = []
            budget_seen = 0
            cancelled = set()
            for step in range(60):
                op = rng.randrange(8)
                try:
                    if op == 0 or not ids:
                        tid = f"t{len(ids)}"
                        deps = [rng.choice(ids)] if ids and rng.random() < 0.4 else []
                        m.submit(tid, "eng", deps=deps,
                                 requires_real=rng.random() < 0.3)
                        ids.append(tid)
                    elif op == 1:
                        m.claim(rng.choice(ids), rng.choice(["eng1", "e-one", "eng2"]),
                                "eng", lease_seconds=rng.choice([5, 500]),
                                reassessment=f"reassess-{trial}-{step}")
                    elif op == 2:
                        tid = rng.choice(ids)
                        maker = m.state["tasks"][tid]["assignee"] or "eng1"
                        m.complete(tid, maker, {"step": step},
                                   evidence=rng.choice([PASS_EV, MOCK_EV, []]),
                                   lease_generation=m.state["tasks"][tid]["lease_generation"])
                    elif op == 3:
                        tid = rng.choice(ids)
                        m.verify(tid,
                                 rng.choice(["ver1", "eng1", "e-one"]),
                                 rng.random() < 0.7, **bind(m, tid))
                    elif op == 4:
                        tid = rng.choice(ids)
                        m.cancel(tid)
                        cancelled.add(tid)
                    elif op == 5:
                        m.spend(rng.randrange(0, 8))
                    elif op == 6:
                        now[0] += rng.choice([1, 100])
                        # expired running leases are the one audit-visible
                        # transient; reclaim-or-cancel resolves them, so
                        # only assert the rest here
                        codes = {c for c, _ in m.check()}
                        self.assertLessEqual(codes, {"I04"})
                        continue
                    else:
                        m = InvariantMachine.from_dict(
                            m.to_dict(), clock=lambda: now[0])
                except InvariantError:
                    pass
                # invariants hold after every accepted/rejected transition
                # (except possibly an expired-lease transient, I04)
                codes = {c for c, _ in m.check()}
                self.assertLessEqual(codes, {"I04"},
                                     f"trial {trial} step {step}: {m.check()}")
                self.assertGreaterEqual(m.state["budget_used"], budget_seen)
                budget_seen = m.state["budget_used"]
                for tid in cancelled:
                    self.assertEqual(m.state["tasks"][tid]["status"], "cancelled")


if __name__ == "__main__":
    unittest.main()

class TestDEF005I09(unittest.TestCase):
    def test_criteria_change_invalidates_verified_and_rejects_maker(self):
        m=InvariantMachine(new_state(budget_limit=10,criteria=["a"]))
        m.register_agent("maker",role="dev"); m.register_agent("checker",role="verifier",authority="admin")
        m.submit("t1","dev"); c=m.claim("t1","maker","dev")
        m.complete("t1","maker",{"x":1},evidence=[{"result":"PASS","dependency_mode":"real","command":"make test","exit_code":0,"success":True}],lease_generation=c["lease_generation"])
        m.verify("t1", "checker", True, **bind(m, "t1"))
        self.assertEqual(m.state["tasks"]["t1"]["status"],"verified")
        with self.assertRaises(InvariantError): m.change_criteria(["b"],reviewed_by="maker")
        m.change_criteria(["b"],reviewed_by="checker")
        self.assertNotEqual(m.state["tasks"]["t1"]["status"],"verified")


class TestI09StaleEvidenceLifecycle(unittest.TestCase):
    """DEF005/I09: criteria change invalidates verified; stale evidence
    must not restore it. New criteria-bound evidence or authorised
    non-maker compatibility review required. Restart persistence."""
    def _verified(self):
        m,_=machine()
        m.register_agent("maker",aliases=["maker-alias"])
        m.register_agent("checker",role="verifier",authority="admin")
        m.submit("t1","dev"); c=m.claim("t1","maker","dev")
        m.complete("t1","maker",{"x":1},evidence=[{"result":"PASS","dependency_mode":"real","command":"make test","exit_code":0,"success":True,"id":"ev-old"}],lease_generation=c["lease_generation"])
        m.verify("t1", "checker", False,"bad output", **bind(m, "t1"))
        c=m.claim("t1","maker","dev",reassessment="root cause fixed")
        m.complete("t1","maker",{"x":2},evidence=[{"result":"PASS","dependency_mode":"real","command":"make test","exit_code":0,"success":True,"id":"ev-old"}],lease_generation=c["lease_generation"])
        m.verify("t1", "checker", True, **bind(m, "t1"))
        self.assertEqual(m.state["tasks"]["t1"]["status"],"verified")
        return m
    def test_full_lifecycle_stale_reapprove_fails_new_evidence_passes(self):
        import json as _json
        m=self._verified()
        with self.assertRaises(InvariantError):
            m.change_criteria(["tests pass","docs"],reviewed_by="maker-alias")
        m.change_criteria(["tests pass","docs"],reviewed_by="checker")
        t=m.state["tasks"]["t1"]
        self.assertEqual(t["status"],"done"); self.assertTrue(t["stale_criteria"])
        with self.assertRaises(InvariantError) as cm:
            m.verify("t1", "checker", True, **bind(m, "t1"))
        self.assertEqual(cm.exception.code,"I09")
        m.add_evidence("t1","maker",[{"result":"PASS","dependency_mode":"real","command":"make test","exit_code":0,"success":True,"id":"ev-old"}])
        with self.assertRaises(InvariantError):
            m.verify("t1", "checker", True, **bind(m, "t1"))
        m=InvariantMachine.from_dict(_json.loads(_json.dumps(m.to_dict())))
        self.assertTrue(m.state["tasks"]["t1"]["stale_criteria"])
        with self.assertRaises(InvariantError):
            m.verify("t1", "checker", True, **bind(m, "t1"))
        m.add_evidence("t1","maker",[{"result":"PASS","dependency_mode":"real","id":"ev-new",
                                       "command":"make test v2","exit_code":0,"success":True,
                                       "criteria_hash":m.state["criteria_hash"]}])
        m.verify("t1", "checker", True, **bind(m, "t1"))
        self.assertEqual(m.state["tasks"]["t1"]["status"],"verified")
        self.assertFalse(m.state["tasks"]["t1"]["stale_criteria"])
        self.assertEqual(m.check(),[])
    def test_compatibility_review_by_non_maker_only(self):
        m=self._verified()
        m.change_criteria(["tests pass","docs"],reviewed_by="checker")
        with self.assertRaises(InvariantError):
            m.compatibility_review("t1","maker-alias","looks fine")
        with self.assertRaises(InvariantError):
            m.compatibility_review("t1","checker","  ")
        m.compatibility_review("t1","checker","docs criterion met by existing output")
        m.verify("t1", "checker", True, **bind(m, "t1"))
        self.assertEqual(m.state["tasks"]["t1"]["status"],"verified")
        m.change_criteria(["tests pass","docs","perf"],reviewed_by="checker")
        with self.assertRaises(InvariantError):
            m.verify("t1", "checker", True, **bind(m, "t1"))
    def test_done_task_evidence_stale_after_change(self):
        m,_=machine(); m.register_agent("maker",role="dev"); m.register_agent("checker",role="verifier",authority="admin")
        m.submit("t1","dev"); c=m.claim("t1","maker","dev")
        m.complete("t1","maker",{"x":1},evidence=[{"result":"PASS","dependency_mode":"real","command":"make test","exit_code":0,"success":True}],lease_generation=c["lease_generation"])
        m.change_criteria(["other"],reviewed_by="checker")
        with self.assertRaises(InvariantError) as cm:
            m.verify("t1", "checker", True, **bind(m, "t1"))
        self.assertEqual(cm.exception.code,"I09")
