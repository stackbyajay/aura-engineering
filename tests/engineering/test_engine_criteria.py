"""Packet010 practical-workflow defect: I09 transitions existed only on
the in-memory InvariantMachine. The persistent Engine (lock + anchored
hash chain) had no change_criteria/add_evidence/compatibility_review,
and _validate_chain rejected the legitimate criteria-invalidation
cycle (prior verified event + evidence appended after completion), so
a real Engine workflow could never re-verify after a criteria change
without bypassing the chain. Regression: full cycle via Engine only.
"""
import json, pathlib, sys, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from aura.engine import Engine, EngineError, acceptance_binding

EV = [{"result": "PASS", "dependency_mode": "real", "command": "run v1",
       "exit_code": 0, "success": True}]


class EngineCriteriaCycle(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(); p = pathlib.Path(self.d.name)
        self.sp, self.ep = p / "s.json", p / "ev.jsonl"
        e = self.e = Engine(self.sp, self.ep)
        e.register_agent("maker", role="engineering")
        e.register_agent("ver", role="verifier",authority="admin")
        e.register_agent("critrev", role="reviewer",authority="admin")
        e.submit_workflow("w", [{"id": "a", "title": "A", "role": "engineering",
                                 "requires_real": True}])
        c = e.claim("w:a", "maker", "engineering")
        done = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                          lease_generation=c["lease_generation"])
        e.verify("w:a", "ver", True, **acceptance_binding(done))

    def tearDown(self): self.d.cleanup()

    def binding(self):
        st = self.e.status(); t = st["tasks"]["w:a"]
        b = acceptance_binding(t)
        b.update(expected_criteria_hash=st["criteria_hash"],
                 expected_criteria_version=st["criteria_version"],
                 expected_evidence_generation=t["evidence_generation"])
        return b

    def test_criteria_change_stale_blocked_new_evidence_reverifies_restart(self):
        e = self.e
        self.assertEqual(e.change_criteria(["c2"], reviewed_by="critrev"), 2)
        t = e.status()["tasks"]["w:a"]
        self.assertEqual((t["status"], t["stale_criteria"]), ("done", True))
        with self.assertRaises(EngineError):  # stale evidence alone
            e.verify("w:a", "ver", True, **self.binding())
        with self.assertRaises(EngineError):  # only maker adds evidence
            e.add_evidence("w:a", "ver", EV)
        e.add_evidence("w:a", "maker",
                       [dict(EV[0], command="run v2 under criteria v2")])
        self.assertEqual(e.verify("w:a", "ver", True, **self.binding())["status"],
                         "verified")
        e2 = Engine(self.sp, self.ep)  # restart reload
        self.assertTrue(e2.chain_valid())
        self.assertEqual(e2.status()["tasks"]["w:a"]["status"], "verified")
        self.assertEqual(e2.status()["criteria_version"], 2)
        kinds = [json.loads(l)["event"] for l in self.ep.read_text().splitlines()]
        self.assertIn("criteria_changed", kinds); self.assertIn("evidence_added", kinds)

    def test_compatibility_review_path_and_guards(self):
        e = self.e
        with self.assertRaises(EngineError):  # maker cannot review criteria
            e.change_criteria(["c2"], reviewed_by="maker")
        with self.assertRaises(EngineError):  # unregistered reviewer
            e.change_criteria(["c2"], reviewed_by="nobody")
        n = e.status()["evidence_anchor"]["count"]
        self.assertEqual(e.change_criteria([], reviewed_by="critrev"), 1)  # no-op
        self.assertEqual(e.status()["evidence_anchor"]["count"], n)
        e.change_criteria(["c2"], reviewed_by="critrev")
        with self.assertRaises(EngineError):  # maker compat review forbidden
            e.compatibility_review("w:a", "maker", reason="ok")
        e.compatibility_review("w:a", "critrev", reason="output still meets c2")
        self.assertEqual(e.verify("w:a", "ver", True, **self.binding())["status"],
                         "verified")
        self.assertTrue(Engine(self.sp, self.ep).chain_valid())


if __name__ == "__main__":
    unittest.main()
