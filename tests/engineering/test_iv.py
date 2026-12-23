"""IV-001..016 adjacent verifier regressions (IV-010/015 design-level,
registry OPEN_DESIGN, not claimed fixed here)."""
import copy, json, math, pathlib, sys, tempfile, time, unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import InvariantMachine, InvariantError, new_state, check_state
from aura.engine import Engine, EngineError, acceptance_binding
from quality_gate import validate
from test_quality_gate import good
from test_rev009 import bind_task, imachine, idone, engine, edone, PASS_EV

class IV(unittest.TestCase):
    def test_iv001_unicode_identity(self):
        for alias in ("maker\u200b", "ｍａｋｅｒ", "MAKER\ufeff"):
            m = imachine(); t = idone(m)
            with self.assertRaises(InvariantError, msg=repr(alias)):
                m.register_agent(alias, role="verifier",authority="admin")
            with self.assertRaises(InvariantError, msg=repr(alias)):
                m.verify("t", alias, True, **bind_task(t))
        m = good(); m["review"]["reviewer"] = "muse\u200b"
        self.assertTrue(validate(copy.deepcopy(m)))
        m = good(); m["review"]["reviewer"] = "ｍｕｓｅ"
        self.assertTrue(validate(copy.deepcopy(m)))
        self.assertEqual(validate(good()), [])

    def test_iv002_engine_i06_reassessment_identical_output(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); t = edone(e)
            e.verify("w:a", "ver", False, "bad", **acceptance_binding(t))
            with self.assertRaises(EngineError):  # no reassessment
                e.claim("w:a", "maker", "dev")
            c = e.claim("w:a", "maker", "dev", reassessment="root cause fixed")
            with self.assertRaises(EngineError):  # identical rejected output
                e.complete("w:a", "maker", {"v": 1},
                           lease_generation=c["lease_generation"])
            e.complete("w:a", "maker", {"v": 2},
                       lease_generation=c["lease_generation"])
            t = e.status()["tasks"]["w:a"]
            e.verify("w:a", "ver", True, **acceptance_binding(t))

    def test_iv003_colon_collision(self):
        with tempfile.TemporaryDirectory() as d:
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            with self.assertRaises(EngineError):
                e.submit_workflow("a:b", [{"id": "c", "title": "x", "role": "dev"}])
            with self.assertRaises(EngineError):
                e.submit_workflow("a", [{"id": "b:c", "title": "x", "role": "dev"}])
            e.submit_workflow("a", [{"id": "b", "title": "x", "role": "dev"}])
            self.assertEqual(list(e.status()["tasks"]), ["a:b"])

    def test_iv004_budget_validation(self):
        m = InvariantMachine(new_state(budget_limit=10))
        for bad in (float("nan"), float("inf"), True, "5", None, -1):
            with self.assertRaises(InvariantError, msg=repr(bad)):
                m.spend(bad)
        self.assertEqual(m.spend(5), 5)
        with self.assertRaises(InvariantError):
            m.spend(6)
        state = m.to_dict(); state["budget_used"] = float("nan")
        self.assertIn("I07", {c for c, _ in check_state(state)})

    def test_iv005_lease_and_maker_registration(self):
        m = imachine(); m.submit("t", "dev")
        for bad in (float("nan"), float("inf"), 0, -1, True, "300"):
            with self.assertRaises(InvariantError, msg=repr(bad)):
                m.claim("t", "maker", "dev", lease_seconds=bad)
        with self.assertRaises(InvariantError):  # unregistered maker
            m.claim("t", "total-stranger", "dev")
        m.register_agent("wrongrole", role="ops")
        with self.assertRaises(InvariantError):  # registered, wrong role
            m.claim("t", "wrongrole", "dev")
        m.claim("t", "maker", "dev")  # positive
        with tempfile.TemporaryDirectory() as d:
            e = engine(d)
            with self.assertRaises(EngineError):
                e.claim("w:a", "stranger", "dev")
            with self.assertRaises(EngineError):
                e.claim("w:a", "maker", "dev", lease_seconds=float("nan"))

    def test_iv006_complete_partial_mutation(self):
        m = imachine(); m.submit("t", "dev")
        c = m.claim("t", "maker", "dev")
        with self.assertRaises(InvariantError):
            m.complete("t", "maker", {"v": 2},
                       evidence=[{"result": "PASS", "attempt": 999}],
                       lease_generation=c["lease_generation"])
        t = m.state["tasks"]["t"]
        self.assertEqual(t["status"], "running")
        self.assertIsNone(t["output"]); self.assertIsNone(t["output_hash"])
        self.assertIsNone(t["completed_lease_generation"])
        m.complete("t", "maker", {"v": 2}, evidence=PASS_EV,
                   lease_generation=c["lease_generation"])

    def test_iv007_criteria_reviewer_not_future_maker(self):
        m = imachine()
        m.register_agent("future", role="dev")
        with self.assertRaises(InvariantError):  # maker role cannot review
            m.change_criteria(["weakened"], reviewed_by="future")
        m.change_criteria(["c2"], reviewed_by="critrev")
        m.submit("t", "reviewer")  # critrev tries to make under own criteria
        with self.assertRaises(InvariantError):
            m.claim("t", "critrev", "reviewer")
        t = idone(m, "u")  # ordinary maker unaffected
        m.verify("u", "ver", True, **bind_task(t))

    def test_iv008_role_type_confusion(self):
        m = imachine(); t = idone(m)
        for bad in (["verifier"], {"r": 1}, 7, "", "  "):
            with self.assertRaises(InvariantError, msg=repr(bad)):
                m.register_agent("x", role=bad)
        state = m.to_dict(); state["agents"]["ver"]["role"] = ["verifier"]
        m2 = InvariantMachine.from_dict(state)
        with self.assertRaises(InvariantError):
            m2.verify("t", "ver", True, **bind_task(m2.state["tasks"]["t"]))

    def test_iv009_persistence_tamper(self):
        m = imachine(); t = idone(m)
        d = m.to_dict(); d["criteria_version"] = 99; del d["criteria_binding"]
        m2 = InvariantMachine.from_dict(d)
        self.assertNotIn("criteria_binding", m2.state)
        self.assertIn("I09", {c for c, _ in m2.check()})
        m2.add_evidence("t", "maker", PASS_EV)
        with self.assertRaises(InvariantError):
            m2.verify("t", "ver", True, **bind_task(m2.state["tasks"]["t"]))
        with tempfile.TemporaryDirectory() as td:
            e = engine(td, specs=[{"id": "a", "title": "A", "role": "dev"},
                                  {"id": "b", "title": "B", "role": "dev",
                                   "deps": ["a"]}])
            st = json.loads((pathlib.Path(td) / "s.json").read_text())
            st["tasks"]["w:a"]["status"] = "verified"
            st["tasks"]["w:a"]["verdict"] = None
            (pathlib.Path(td) / "s.json").write_text(json.dumps(st))
            with self.assertRaises(EngineError):  # reload audit
                Engine(f"{td}/s.json", f"{td}/ev.jsonl")
        with tempfile.TemporaryDirectory() as td:
            e = engine(td); t = edone(e)
            p = pathlib.Path(td) / "ev.jsonl"
            lines = p.read_text().splitlines()
            p.write_text("\n".join(lines[:-1]) + "\n")  # truncate completed
            st = json.loads((pathlib.Path(td) / "s.json").read_text())
            st["evidence_anchor"] = None  # delete anchor to bless truncation
            (pathlib.Path(td) / "s.json").write_text(json.dumps(st))
            with self.assertRaises(EngineError):
                Engine(f"{td}/s.json", f"{td}/ev.jsonl")

    def test_iv011_chain_rejection_event_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); t = edone(e)
            e.log.append("rejected", "ver", "w:a", {"attempt": 1})
            ent = e.log.entries()[-1]
            e.state["evidence_anchor"] = {"count": ent["seq"],
                                          "head_hash": ent["hash"]}
            e._save()
            with self.assertRaises(EngineError):
                e.verify("w:a", "ver", True, **acceptance_binding(t))

    def test_iv012_mock_real_levels(self):
        for lvl in ("L4", "L5", "L6", "L7", "L8"):
            m = good()
            m["evidence"][1].update(level=lvl, dependency_mode="mock")
            m["claims"][0]["required_levels"] = ["L2", lvl]
            self.assertTrue(validate(copy.deepcopy(m)), lvl)
        self.assertEqual(validate(good()), [])

    def test_iv013_contradictory_declarations(self):
        m = good(); m["acceptance_criteria"]["current_hash"] = "OTHER"
        self.assertTrue(validate(copy.deepcopy(m)))
        m = good(); m.update(human_approval_required=True, human_approved=True)
        m["approvals"].update(human="alice", human_approved=True)
        m["review"].update(human_approver="bob", human_approved=True)
        self.assertTrue(validate(copy.deepcopy(m)))

    def test_iv014_type_confusion_no_crash(self):
        weird = [None, True, 1, 1.5, float("nan"), "x", [], {}, ["x"], {"a": 1}]
        paths = [("verdict",), ("commit",), ("implementer",),
                 ("review", "decision"), ("review", "reviewer"),
                 ("claims", 0, "status"), ("claims", 0, "mandatory"),
                 ("evidence", 0, "result"), ("evidence", 0, "exit_code"),
                 ("metrics", "executed"), ("execution", "budget_used"),
                 ("acceptance_criteria", "hash")]
        for p in paths:
            for w in weird:
                m = good(); cur = m
                for k in p[:-1]: cur = cur[k]
                cur[p[-1]] = copy.deepcopy(w)
                out = validate(m)  # must not raise
                self.assertIsInstance(out, list, (p, w))

    def test_iv016_metrics_progress_duplicate_findings(self):
        m = good(); m["metrics"] = {"executed": 1, "passed": 10, "failed": 0,
                                    "success_rate_percent": 100}
        self.assertTrue(validate(copy.deepcopy(m)))
        m = good(); m["progress"] = {"numerator": 1, "denominator": 100,
                                     "percent": 100}
        self.assertTrue(validate(copy.deepcopy(m)))
        m = good(); m["progress"] = {"numerator": 1, "denominator": 4,
                                     "percent": 25}
        self.assertEqual(validate(copy.deepcopy(m)), [])
        m = good()
        m["findings"] = [{"id": "F1", "severity": "P0",
                          "status": "ACCEPTED_RISK", "accepted_by": "chatgpt"},
                         {"id": "F1", "severity": "P0",
                          "status": "ACCEPTED_RISK", "accepted_by": "chatgpt"}]
        self.assertTrue(validate(copy.deepcopy(m)))

if __name__ == "__main__":
    unittest.main()
