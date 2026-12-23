"""REV010-001..007 + REV009-005 (GOV-REV-010, 72/100). Exact definitions:
001 previous review approves after criteria revision; 002 contradictory/
incomplete execution evidence qualifies real-required (null exit, pending,
failed+successful); 003 persistence failure after state replacement /
dir-sync leaves Engine unable to restart; 004 outdated human approval
generation supports GO; 005 unrelated assertion in mutant credited
KILLED; 006 independent-verifier artefacts drifted; 007 historical
registry definitions rewritten. REV009-005 obsolete criteria decision
survives fresh evidence (validator path)."""
import copy, hashlib, json, os, pathlib, sys, tempfile, unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import InvariantMachine, InvariantError, new_state, execution_failure
from aura.engine import Engine, EngineError, acceptance_binding
from quality_gate import validate
from test_quality_gate import good
import mutation_check

EV = [{"result": "PASS", "dependency_mode": "real", "command": "make test",
       "exit_code": 0, "success": True}]

def machine():
    m = InvariantMachine(new_state(criteria=["c"]))
    m.register_agent("ver", role="verifier",authority="admin"); m.register_agent("maker", role="dev")
    m.register_agent("rev", role="reviewer",authority="admin"); m.register_agent("human1", role="human",authority="admin")
    return m

def done(m, tid="t", evidence=None, output=None, **kw):
    m.submit(tid, "dev", **kw); c = m.claim(tid, "maker", "dev")
    m.complete(tid, "maker", {"v": 1} if output is None else output,
               evidence=EV if evidence is None else evidence,
               lease_generation=c["lease_generation"])
    return m.state["tasks"][tid]

def bind(t):
    return dict(expected_task_id=t["id"], expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"], expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=t.get("criteria_hash"),
                expected_criteria_version=t.get("criteria_version"),
                expected_evidence_generation=t.get("evidence_generation", 0),
                decision_id=uuid.uuid4().hex)

class Rev010(unittest.TestCase):
    def test_001_previous_review_after_criteria_revision(self):
        m = machine(); t = done(m, requires_real=True); old = bind(t)
        m.change_criteria(["c", "docs"], reviewed_by="rev")
        m.compatibility_review("t", "rev", reason="still compatible")
        with self.assertRaises(InvariantError):  # old v1 review binding
            m.verify("t", "ver", True, **old)
        t = m.state["tasks"]["t"]  # positive: fresh review at v2
        fresh = bind(t); fresh.update(
            expected_criteria_hash=m.state["criteria_hash"],
            expected_criteria_version=m.state["criteria_version"])
        m.verify("t", "ver", True, **fresh)
        self.assertEqual(m.state["tasks"]["t"]["status"], "verified")
        # running across criteria change cannot verify on stale output
        m = machine(); m.submit("t", "dev"); c = m.claim("t", "maker", "dev")
        m.change_criteria(["c2"], reviewed_by="rev")
        m.complete("t", "maker", {"v": 1}, evidence=EV,
                   lease_generation=c["lease_generation"])
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, **bind(m.state["tasks"]["t"]))
        # validator: string criteria_revision mismatch
        g = good(); g["criteria_revision"] = "v2"; g["review"]["criteria_revision"] = "v1"
        self.assertIn("REV010-001", {c for c, _ in validate(g)})

    def test_002_contradictory_incomplete_evidence(self):
        for rec in ({"exit_code": None}, {"status": "PENDING"},
                    {"execution_status": "RUNNING"}, {"state": "QUEUED"},
                    {"execution": {"success": False, "exit_code": 1}}):
            self.assertTrue(execution_failure(rec), rec)
        bad_evidence = [
            [{"result": "PASS", "dependency_mode": "real", "exit_code": None}],
            [{"result": "PASS", "dependency_mode": "real", "status": "PENDING",
              "exit_code": 0}],
            EV + [{"result": "PASS", "dependency_mode": "real",
                   "success": False, "exit_code": 1}],
            [{"result": "PASS", "dependency_mode": "real"}],  # bare label
        ]
        for ev in bad_evidence:
            m = machine(); t = done(m, requires_real=True, evidence=ev)
            with self.assertRaises(InvariantError, msg=repr(ev)):
                m.verify("t", "ver", True, **bind(t))
        m = machine(); t = done(m, requires_real=True, output={"status": "PENDING"})
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, **bind(t))
        m = machine(); t = done(m, requires_real=True)  # positive control
        m.verify("t", "ver", True, **bind(t))
        g = good(); g["evidence"][0]["status"] = "PENDING"
        self.assertTrue(validate(g))
        g = good(); g["execution"]["state"] = "PENDING"
        self.assertTrue(validate(g))

    def test_003_dir_sync_failure_restartable(self):
        with tempfile.TemporaryDirectory() as d:
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            e.register_agent("ver", role="verifier",authority="admin"); e.register_agent("maker", role="dev")
            e.submit_workflow("w", [{"id": "a", "title": "A", "role": "dev"}])
            c = e.claim("w:a", "maker", "dev")
            e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                       lease_generation=c["lease_generation"])
            t = e.status()["tasks"]["w:a"]
            orig = os.fsync
            def dir_fail(fd):
                import stat
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("injected directory-sync failure")
                return orig(fd)
            os.fsync = dir_fail
            try:
                with self.assertRaises(OSError):
                    e.verify("w:a", "ver", True, **acceptance_binding(t))
            finally:
                os.fsync = orig
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")  # restart works
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"], "done")
            t = e2.status()["tasks"]["w:a"]  # retry succeeds
            e2.verify("w:a", "ver", True, **acceptance_binding(t))
            self.assertEqual(Engine(f"{d}/s.json", f"{d}/ev.jsonl")
                             .status()["tasks"]["w:a"]["status"], "verified")

    def test_004_outdated_human_approval_generation(self):
        for key in ("evidence_generation", "criteria_generation", "generation"):
            g = good()
            for e in g["evidence"]:
                e["generation"] = 2; e["evidence_generation"] = 2
            g["evidence_generation"] = 2
            g["review"]["generation"] = 2; g["review"]["evidence_generation"] = 2
            g["human_approval_required"] = True
            g["approvals"] = {"verifier": "ci", "approver": "ajay",
                              "human_approved": True, "human_approver": "ajay",
                              key: 1}
            self.assertIn("REV010-004", {c for c, _ in validate(g)}, key)
        g = good(); g["human_approval_required"] = True
        g["approvals"].pop("evidence_generation", None)
        self.assertTrue(validate(g))  # unbound human approval
        # machine: human decision predating fresh evidence
        m = machine(); t = done(m, human_approval_required=True); old = bind(t)
        m.add_evidence("t", "maker", EV)
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, human_approver="human1",
                     human_approved=True, **old)

    def test_009_005_obsolete_decision_fresh_evidence_validator(self):
        g = good()
        for e in g["evidence"]:
            e.pop("generation", None); e.pop("evidence_generation", None)
        g.pop("evidence_generation", None)
        g["review"]["generation"] = 1; g["review"].pop("evidence_generation", None)
        self.assertTrue(validate(g))  # stripped generations do not evade
        g = good(); g["review"]["generation"] = 1  # masking conflicting keys
        g["review"]["evidence_generation"] = 2
        self.assertTrue(validate(g))
        g = good()
        for e in g["evidence"]:
            e["generation"] = 2; e["evidence_generation"] = 2
        g["evidence_generation"] = 2
        g["review"]["generation"] = 2; g["review"]["evidence_generation"] = 2
        g["approvals"]["evidence_generation"] = 2
        g["acceptance_criteria"]["compatibility_review"] = {"generation": 1}
        self.assertIn("REV009-005", {c for c, _ in validate(g)})
        del g["acceptance_criteria"]["compatibility_review"]
        self.assertEqual(validate(copy.deepcopy(g)), [])  # positive

    def test_005_unrelated_assertion_not_killed(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "mod.py").write_text("def f():\n    return True\n")
            def mut(mid, new):
                return {"id": mid, "file": "mod.py", "old": "return True",
                        "new": new,
                        "probe": f'from mod import f\nassert f(), "PROBE_ASSERT:{mid}"\n'}
            cases = [mut("genuine", "return False"),
                     mut("unrelated", "assert False, 'unrelated invariant'\n    return True")]
            results = {r["id"]: r for r in mutation_check.run(root, cases)}
            self.assertEqual(results["genuine"]["status"], "KILLED", results)
            self.assertEqual(results["unrelated"]["status"], "ERROR", results)

    def test_006_independent_probe_artefact_exercises_behaviour(self):
        probe = ROOT / "reviews/independent/probe_rev010.py"
        self.assertTrue(probe.is_file())
        import subprocess
        r = subprocess.run([sys.executable, str(probe)], capture_output=True,
                           text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ALL BLOCKED AS EXPECTED", r.stdout)
        self.assertNotIn("unregistered maker", r.stdout)

    def test_007_registry_definitions_immutable_baseline(self):
        reg = json.loads((ROOT / "reviews/findings/registry.json").read_text())
        baseline = json.loads(
            (ROOT / "reviews/findings/registry_baseline.json").read_text())
        ids = [f["id"] for f in reg["findings"]]
        self.assertEqual(len(ids), len(set(ids)))
        for f in reg["findings"]:
            digest = hashlib.sha256(f["definition"].encode()).hexdigest()
            self.assertEqual(baseline.get(f["id"]), digest,
                             f"definition rewritten: {f['id']}")
        md = (ROOT / "reviews/findings/REGISTRY.md").read_text()
        self.assertIn("NEW001 original", md)  # history restored, not hidden
        for rid in [f"REV010-00{i}" for i in range(1, 8)]:
            self.assertIn(rid, ids)

if __name__ == "__main__":
    unittest.main()
