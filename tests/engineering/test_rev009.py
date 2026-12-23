"""REV009 regression tests (GOV-REV-009, packet007): each defect test fails
on pre-fix behaviour; positive controls pass before and after.

001 review binding reused across tasks/contracts; 002 failed/NOT_TESTED/
success=False execution satisfies real-required; 003 runner accepts deletion
of final evidence event; 004 evidence append + state save not atomic;
005 obsolete criteria decision survives fresh evidence; 006 mutation
classifier credits RuntimeError containing AssertionError text; 007 existing
principal role reassigned via ordinary registration; 008 idempotency key
reuse with different workflow requirements silently returns original.
"""
import copy, json, pathlib, sys, tempfile, unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering")); sys.path.insert(0, str(ROOT / "scripts"))
from aura.invariants import InvariantMachine, InvariantError, new_state, check_state
from aura.engine import Engine, EngineError, acceptance_binding
from quality_gate import validate
import mutation_check
from test_quality_gate import good

PASS_EV = [{"result": "PASS", "dependency_mode": "real", "command": "make test", "exit_code": 0, "success": True}]

def bind_task(t):
    return dict(expected_task_id=t["id"], expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"], expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=t.get("criteria_hash"),
                expected_criteria_version=t.get("criteria_version"),
                expected_evidence_generation=t.get("evidence_generation", 0),
                decision_id=uuid.uuid4().hex)

def imachine():
    m = InvariantMachine(new_state(criteria=["tests pass"]))
    m.register_agent("ver", role="verifier",authority="admin"); m.register_agent("human1", role="human",authority="admin")
    m.register_agent("critrev", role="reviewer",authority="admin"); m.register_agent("maker", role="dev")
    return m

def idone(m, tid="t", output=None, evidence=None, **submit_kw):
    m.submit(tid, "dev", **submit_kw)
    c = m.claim(tid, "maker", "dev")
    m.complete(tid, "maker", {"v": 1} if output is None else output,
               evidence=PASS_EV if evidence is None else evidence,
               lease_generation=c["lease_generation"])
    return m.state["tasks"][tid]

def engine(d, specs=None):
    e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
    e.register_agent("ver", role="verifier",authority="admin"); e.register_agent("human1", role="human",authority="admin"); e.register_agent("maker", role="dev")
    e.submit_workflow("w", specs or [{"id": "a", "title": "A", "role": "dev"}])
    return e

def edone(e, tid="w:a", output=None, evidence=()):
    c = e.claim(tid, "maker", "dev")
    e.complete(tid, "maker", {"v": 1} if output is None else output,
               evidence=evidence, lease_generation=c["lease_generation"])
    return e.status()["tasks"][tid]

class Rev009(unittest.TestCase):
    # 001 -----------------------------------------------------------------
    def test_001_binding_reused_across_tasks_and_contracts(self):
        m = imachine()
        ta = idone(m, "a", contract_id="contract-A")
        tb = idone(m, "b", contract_id="contract-B")
        # identical output/attempt/lease generation: only task/contract differ
        self.assertEqual(ta["output_hash"], tb["output_hash"])
        with self.assertRaises(InvariantError):  # A's review applied to B
            m.verify("b", "ver", True, **bind_task(ta))
        with self.assertRaises(InvariantError):  # task/contract omitted
            m.verify("b", "ver", True, expected_output_hash=tb["output_hash"],
                     expected_attempt=tb["attempts"],
                     expected_lease_generation=tb["completed_lease_generation"])
        with self.assertRaises(InvariantError):  # contract omitted
            b = bind_task(tb); del b["expected_contract_id"]
            m.verify("b", "ver", True, **b)
        with self.assertRaises(InvariantError):  # wrong contract, right task
            b = bind_task(tb); b["expected_contract_id"] = "contract-A"
            m.verify("b", "ver", True, **b)
        self.assertEqual(m.state["tasks"]["b"]["status"], "done")  # atomic
        m.verify("b", "ver", True, **bind_task(tb))  # positive control
        m.verify("a", "ver", True, **bind_task(ta))
        with tempfile.TemporaryDirectory() as d:
            e = engine(d, specs=[{"id": "a", "title": "A", "role": "dev",
                                  "contract_id": "contract-A"},
                                 {"id": "b", "title": "B", "role": "dev",
                                  "contract_id": "contract-B"}])
            ta = edone(e, "w:a"); tb = edone(e, "w:b")
            with self.assertRaises(EngineError):
                e.verify("w:b", "ver", True, **acceptance_binding(ta))
            e.verify("w:b", "ver", True, **acceptance_binding(tb))
            # restart/reload: binding still enforced from persisted state
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            with self.assertRaises(EngineError):
                e2.verify("w:a", "ver", True, **acceptance_binding(tb))
            e2.verify("w:a", "ver", True, **acceptance_binding(ta))

    def test_001_validator_review_contract_binding(self):
        m = good(); m["contract_id"] = "C-1"
        for e in m["evidence"]: e["contract_id"] = "C-1"
        self.assertTrue(validate(copy.deepcopy(m)))  # review unbound to contract
        m["review"]["contract_id"] = "C-OTHER"
        self.assertTrue(validate(copy.deepcopy(m)))
        m["review"]["contract_id"] = "C-1"
        self.assertEqual(validate(copy.deepcopy(m)), [])  # positive control

    # 002 -----------------------------------------------------------------
    def test_002_failed_execution_cannot_satisfy_real(self):
        bad_evidence = [
            [{"result": "PASS", "dependency_mode": "real", "success": False}],
            [{"result": "PASS", "dependency_mode": "real", "exit_code": 1}],
            [{"result": "PASS", "dependency_mode": "real", "status": "NOT_TESTED"}],
            [{"result": "PASS", "dependency_mode": "real", "execution_status": "FAILED"}],
            [{"result": "NOT_TESTED", "dependency_mode": "real"}],
            [{"result": "PASS", "dependency_mode": "real", "success": "false"}],
        ]
        for ev in bad_evidence:
            m = imachine(); t = idone(m, evidence=ev, requires_real=True)
            with self.assertRaises(InvariantError, msg=repr(ev)):
                m.verify("t", "ver", True, **bind_task(t))
            self.assertEqual(m.state["tasks"]["t"]["status"], "done")
        bad_outputs = [{"success": False, "provider": "ollama"},
                       {"exit_code": 2, "provider": "ollama"},
                       {"status": "NOT_TESTED", "provider": "ollama"},
                       {"execution_status": "TIMED_OUT", "provider": "ollama"}]
        for out in bad_outputs:
            m = imachine(); t = idone(m, output=out, requires_real=True)
            with self.assertRaises(InvariantError, msg=repr(out)):
                m.verify("t", "ver", True, **bind_task(t))
            m.verify("t", "ver", False, "failed execution", **bind_task(t))
        # positive controls: genuine real success; failed item + genuine item
        m = imachine(); t = idone(m, requires_real=True,
            evidence=[{"result": "PASS", "dependency_mode": "real",
                       "command": "make test",
                       "success": True, "exit_code": 0, "status": "PASS"}],
            output={"command": "ollama run", "success": True,
                    "exit_code": 0, "provider": "ollama"})
        m.verify("t", "ver", True, **bind_task(t))
        # REV010-002: failed + successful together never qualifies
        m = imachine(); t = idone(m, requires_real=True, evidence=[
            {"result": "PASS", "dependency_mode": "real", "success": False},
            {"result": "PASS", "dependency_mode": "real",
             "command": "make test", "success": True,
             "exit_code": 0}])
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, **bind_task(t))
        with tempfile.TemporaryDirectory() as d:  # engine + restart
            e = engine(d, specs=[{"id": "a", "title": "A", "role": "dev",
                                  "requires_real": True}])
            t = edone(e, output={"success": False, "provider": "ollama"},
                      evidence=PASS_EV)
            with self.assertRaises(EngineError):
                e.verify("w:a", "ver", True, **acceptance_binding(t))
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            with self.assertRaises(EngineError):
                e2.verify("w:a", "ver", True, **acceptance_binding(t))

    def test_002_validator_execution_qualification(self):
        for mut in (lambda m: m["evidence"][0].update(success=False),
                    lambda m: m["evidence"][0].update(status="NOT_TESTED"),
                    lambda m: m["evidence"][0].update(execution_status="FAILED"),
                    lambda m: m["evidence"][0].update(success="false"),
                    lambda m: m["execution"].update(success=False)):
            m = good(); mut(m); self.assertTrue(validate(copy.deepcopy(m)), mut)
        m = good(); m["evidence"][0].update(success=True, status="PASS")
        m["execution"]["success"] = True
        self.assertEqual(validate(copy.deepcopy(m)), [])

    # 003 -----------------------------------------------------------------
    def test_003_runner_rejects_final_event_deletion(self):
        import workflow_runner
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(workflow_runner.run(base=d), 0)  # positive
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(workflow_runner.run(base=d, tamper="delete-final"), 1)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(workflow_runner.run(base=d, tamper=True), 1)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(workflow_runner.run(base=d, tamper="empty"), 1)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(workflow_runner.run(base=d), 0)
            p = pathlib.Path(d) / "ev.jsonl"
            lines = p.read_text().splitlines()
            p.write_text("\n".join(lines[:-1]) + "\n")  # delete final event
            self.assertEqual(workflow_runner.check(d), 1)

    def test_003_restart_rejects_deleted_final_and_emptied_chain(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); t = edone(e)
            e.verify("w:a", "ver", True, **acceptance_binding(t))
            p = pathlib.Path(d) / "ev.jsonl"; original = p.read_text()
            lines = original.splitlines()
            p.write_text("\n".join(lines[:-1]) + "\n")  # delete final event
            with self.assertRaises(EngineError):  # restart must not accept
                Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            p.write_text("")  # emptied (REV008-003 partial)
            with self.assertRaises(EngineError):
                Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            p.write_text(original)  # positive control: intact restart
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            self.assertTrue(e2.chain_valid())
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"], "verified")

    # 004 -----------------------------------------------------------------
    def test_004_save_failure_rolls_back_evidence_and_state(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); t = edone(e)
            ev_before = (pathlib.Path(d) / "ev.jsonl").read_text()
            state_before = (pathlib.Path(d) / "s.json").read_text()
            real_save = e._save; calls = [0]
            def failing_save():
                calls[0] += 1
                if calls[0] == 1: raise OSError("injected save failure")
                return real_save()
            e._save = failing_save
            with self.assertRaises(OSError):
                e.verify("w:a", "ver", True, **acceptance_binding(t))
            # no persistent inconsistency: files byte-identical, retry works
            self.assertEqual((pathlib.Path(d) / "ev.jsonl").read_text(), ev_before)
            self.assertEqual((pathlib.Path(d) / "s.json").read_text(), state_before)
            e.verify("w:a", "ver", True, **acceptance_binding(t))
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")  # restart consistent
            self.assertTrue(e2.chain_valid())
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"], "verified")

    def test_004_crash_tail_beyond_anchor_rolled_back_on_restart(self):
        # Simulate crash after evidence append, before state save: chain has
        # a valid extra event the persisted anchor does not cover.
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); t = edone(e)
            e.log.append("verified", "ver", "w:a",
                         {"output_hash": t["output_hash"]})
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")  # recovery, not bricked
            self.assertTrue(e2.chain_valid())
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"], "done")
            e2.verify("w:a", "ver", True, **acceptance_binding(t))  # retry
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"], "verified")

    def test_004_failed_op_after_append_leaves_no_orphan_event(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d)
            e.register_agent("maker2", role="dev")
            e.claim("w:a", "maker", "dev", lease_seconds=0.01)
            import time; time.sleep(0.02)  # lease now expired
            ev_before = (pathlib.Path(d) / "ev.jsonl").read_text()
            real_save = e._save
            e._save = lambda: (_ for _ in ()).throw(OSError("injected"))
            with self.assertRaises(OSError):  # appends lease_expired+claimed
                e.claim("w:a", "maker2", "dev")
            e._save = real_save
            self.assertEqual((pathlib.Path(d) / "ev.jsonl").read_text(), ev_before)
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            self.assertTrue(e2.chain_valid())
            e2.claim("w:a", "maker2", "dev")  # retry succeeds

    # 005 -----------------------------------------------------------------
    def test_005_criteria_decision_voided_by_fresh_evidence(self):
        m = imachine(); t = idone(m, requires_real=True)
        m.verify("t", "ver", True, **bind_task(t))
        m.change_criteria(["tests pass", "docs"], reviewed_by="critrev")
        t = m.state["tasks"]["t"]; self.assertTrue(t["stale_criteria"])
        m.compatibility_review("t", "critrev", reason="output still compatible")
        # fresh evidence arrives after the criteria decision: decision is
        # obsolete and must not carry verification on its own
        m.add_evidence("t", "maker",
                       [{"result": "PASS", "dependency_mode": "mock",
                         "command": "mock run", "exit_code": 0,
                         "success": True}])
        self.assertIsNone(m.state["tasks"]["t"]["compatibility_review"])
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, **bind_task(m.state["tasks"]["t"]))
        # positive control: fresh criteria-bound real evidence verifies
        m.add_evidence("t", "maker", [{"result": "PASS", "dependency_mode": "real", "command": "make test v2", "exit_code": 0, "success": True}])
        fresh = bind_task(m.state["tasks"]["t"]); fresh.update(
            expected_criteria_hash=m.state["criteria_hash"],
            expected_criteria_version=m.state["criteria_version"])
        m.verify("t", "ver", True, **fresh)
        self.assertEqual(m.state["tasks"]["t"]["status"], "verified")
        # criteria change again voids everything (adjacent transition)
        m.change_criteria(["tests pass", "docs", "perf"], reviewed_by="critrev")
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, **bind_task(m.state["tasks"]["t"]))
        m.compatibility_review("t", "critrev", reason="re-reviewed at v3")
        fresh = bind_task(m.state["tasks"]["t"]); fresh.update(
            expected_criteria_hash=m.state["criteria_hash"],
            expected_criteria_version=m.state["criteria_version"])
        m.verify("t", "ver", True, **fresh)

    def test_005_validator_decision_generation(self):
        m = good()
        for e in m["evidence"]: e["generation"] = 2; e["evidence_generation"] = 2
        m["evidence_generation"] = 2
        m["review"]["generation"] = 1  # decision predates fresh evidence
        self.assertTrue(validate(copy.deepcopy(m)))
        m = good()
        for e in m["evidence"]: e["generation"] = 2; e["evidence_generation"] = 2
        m["evidence_generation"] = 2  # review unbound to generation
        self.assertTrue(validate(copy.deepcopy(m)))
        m["review"]["generation"] = 2
        m["review"]["evidence_generation"] = 2
        m["approvals"]["evidence_generation"] = 2
        self.assertEqual(validate(copy.deepcopy(m)), [])  # positive
        # human decision generation likewise
        m["human_approval_required"] = True
        m["approvals"].update(human_approved=True, human_approver="ajay",
                              generation=1)
        self.assertTrue(validate(copy.deepcopy(m)))
        m["approvals"]["generation"] = 2
        m["approvals"]["evidence_generation"] = 2
        self.assertEqual(validate(copy.deepcopy(m)), [])

    # 006 -----------------------------------------------------------------
    def test_006_runtime_error_with_assertion_text_not_killed(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d); (root / "mod.py").write_text(
                "def f():\n    return True\n")
            def mut(mid, new, probe=None):
                return {"id": mid, "file": "mod.py", "old": "return True",
                        "new": new,
                        "probe": probe or f'from mod import f\nassert f(), "PROBE_ASSERT:{mid}"\n'}
            cases = [
                mut("killed", "return False"),
                mut("runtime-assertion-text",
                    "raise RuntimeError('AssertionError: not a probe failure')"),
                mut("value-assertion-text",
                    "raise ValueError('AssertionError')"),
                mut("printed-assertion",
                    "print('AssertionError'); return False"),
            ]
            results = {r["id"]: r for r in mutation_check.run(root, cases)}
            self.assertEqual(results["killed"]["status"], "KILLED", results)
            self.assertEqual(results["printed-assertion"]["status"], "KILLED",
                             results)
            for mid in ("runtime-assertion-text", "value-assertion-text"):
                self.assertEqual(results[mid]["status"], "ERROR", results[mid])
                self.assertNotEqual(results[mid]["reason"],
                                    "probe_assertion_failed")

    # 007 -----------------------------------------------------------------
    def test_007_existing_role_cannot_be_reassigned(self):
        m = imachine()
        m.register_agent("eng1", role="engineering")
        with self.assertRaises(InvariantError):
            m.register_agent("eng1", role="verifier",authority="admin")
        with self.assertRaises(InvariantError):
            m.register_agent("ver", role="human",authority="admin")
        with self.assertRaises(InvariantError):  # case/whitespace variant
            m.register_agent(" ENG1 ", role="verifier",authority="admin")
        m.register_agent("eng1", role="engineering")  # same role: idempotent
        m.register_agent("eng1", aliases=["e-one"])   # alias extension, no role
        self.assertEqual(m.state["agents"]["eng1"]["role"], "engineering")
        with tempfile.TemporaryDirectory() as d:
            e = engine(d)
            e.register_agent("eng1", role="engineering")
            with self.assertRaises(EngineError):
                e.register_agent("eng1", role="verifier",authority="admin")
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")  # restart/reload
            with self.assertRaises(EngineError):
                e2.register_agent("eng1", role="human",authority="admin")
            e2.register_agent("eng1", role="engineering")  # positive
            e2.register_agent("ver", role="verifier",authority="admin")       # positive

    # 008 -----------------------------------------------------------------
    def test_008_idempotency_key_different_requirements(self):
        specs = [{"id": "a", "title": "A", "role": "dev"}]
        with tempfile.TemporaryDirectory() as d:
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            self.assertEqual(e.submit_workflow("w", specs), ["w:a"])
            self.assertEqual(e.submit_workflow("w", copy.deepcopy(specs)),
                             ["w:a"])  # same payload: no-op positive
            for different in (
                    [{"id": "a", "title": "A2", "role": "dev"}],
                    [{"id": "a", "title": "A", "role": "ops"}],
                    [{"id": "a", "title": "A", "role": "dev",
                      "requires_real": True}],
                    [{"id": "a", "title": "A", "role": "dev",
                      "human_approval_required": True}],
                    [{"id": "a", "title": "A", "role": "dev"},
                     {"id": "b", "title": "B", "role": "dev", "deps": ["a"]}],
                    [{"id": "b", "title": "B", "role": "dev"}]):
                with self.assertRaises(EngineError, msg=repr(different)):
                    e.submit_workflow("w", different)
            self.assertEqual(sorted(e.status()["tasks"]), ["w:a"])  # unchanged
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")  # restart/reload
            with self.assertRaises(EngineError):
                e2.submit_workflow("w", [{"id": "a", "title": "X",
                                          "role": "dev"}])
            self.assertEqual(e2.submit_workflow("w", specs), ["w:a"])

if __name__ == "__main__":
    unittest.main()
