"""REV008 regression tests: each test fails on f032fa5 (pre-fix) behaviour.

001 alias collision maker independence; 002 attempt+output binding always;
003 emptied/incomplete evidence chain; 004 lease generation; 005 provider
failure not verified; 006 contradictory human-approval flags; plus mock
subclass provider, tampered criteria-version audit, mutation classification.
"""
import copy, json, pathlib, sys, tempfile, unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import InvariantMachine, InvariantError, new_state, check_state
from aura.engine import Engine, EngineError
from aura.llm import LLMWorker, MockLLM, OllamaClient, FaultLLM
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

def imachine(**kw):
    m = InvariantMachine(new_state(criteria=["tests pass"]), **kw)
    m.register_agent("ver", role="verifier",authority="admin"); m.register_agent("human1", role="human",authority="admin"); m.register_agent("maker", role="dev")
    return m

def idone(m, output=None, evidence=None, **submit_kw):
    m.submit("t", "dev", **submit_kw)
    c = m.claim("t", "maker", "dev")
    m.complete("t", "maker", {"v": 1} if output is None else output,
               evidence=PASS_EV if evidence is None else evidence,
               lease_generation=c["lease_generation"])
    return m.state["tasks"]["t"]

def engine(d, specs=None):
    e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
    e.register_agent("ver", role="verifier",authority="admin"); e.register_agent("human1", role="human",authority="admin"); e.register_agent("maker", role="dev")
    e.submit_workflow("w", specs or [{"id": "a", "title": "A", "role": "dev"}])
    return e

def edone(e, output=None):
    c = e.claim("w:a", "maker", "dev")
    e.complete("w:a", "maker", {"v": 1} if output is None else output,
               lease_generation=c["lease_generation"])
    return e.status()["tasks"]["w:a"]

class Rev008(unittest.TestCase):
    # 001 -----------------------------------------------------------------
    def test_001_alias_collision_registration_rejected(self):
        m = imachine(); m.register_agent("maker", aliases=["shared"])
        with self.assertRaises(InvariantError):
            m.register_agent("ver2", aliases=["shared"], role="verifier",authority="admin")
        with self.assertRaises(InvariantError):
            m.register_agent("shared", role="verifier",authority="admin")
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); e.register_agent("maker", aliases=["shared"])
            with self.assertRaises(EngineError):
                e.register_agent("ver2", aliases=["shared"], role="verifier",authority="admin")

    def test_001_posthoc_alias_of_maker_cannot_verify(self):
        # IV-005: maker is registered; a later verifier claiming the
        # maker's identity as an alias collides at registration, and a
        # tampered registry still cannot verify (closure check).
        m = imachine(); t = idone(m)
        with self.assertRaises(InvariantError):
            m.register_agent("sneaky", aliases=["maker"], role="verifier",authority="admin")
        m.state["agents"]["sneaky"] = {"aliases": ["maker"], "role": "verifier"}
        with self.assertRaises(InvariantError):
            m.verify("t", "sneaky", True, **bind_task(t))
        self.assertEqual(m.state["tasks"]["t"]["status"], "done")  # atomic
        self.assertIsNone(m.state["tasks"]["t"]["verdict"])
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); t = edone(e)
            with self.assertRaises(EngineError):
                e.register_agent("sneaky", aliases=["maker"], role="verifier",authority="admin")

    def test_001_tampered_registry_collision_audited(self):
        m = imachine(); t = idone(m)
        state = m.to_dict()
        state["agents"]["ver"]["aliases"] = ["maker"]  # tamper: collision
        codes = {c for c, _ in check_state(state, now=1000)}
        self.assertIn("I01", codes)

    # 002 -----------------------------------------------------------------
    def test_002_binding_always_required_identical_retry(self):
        now = [1000.0]
        m = InvariantMachine(new_state(criteria=["c"]), clock=lambda: now[0])
        m.register_agent("ver", role="verifier",authority="admin"); m.register_agent("maker", role="dev")
        m.submit("t", "dev")
        c1 = m.claim("t", "maker", "dev", lease_seconds=10)
        now[0] += 11  # lease expires; retry produces identical output
        c2 = m.claim("t", "maker", "dev")
        m.complete("t", "maker", {"v": 1}, evidence=PASS_EV,
                   lease_generation=c2["lease_generation"])
        t = m.state["tasks"]["t"]
        old = dict(expected_output_hash=t["output_hash"], expected_attempt=1,
                   expected_lease_generation=c1["lease_generation"])
        with self.assertRaises(InvariantError):  # old approval, attempt omitted
            m.verify("t", "ver", True, expected_output_hash=t["output_hash"])
        with self.assertRaises(InvariantError):  # old attempt+generation
            m.verify("t", "ver", True, **old)
        with self.assertRaises(InvariantError):  # nothing bound
            m.verify("t", "ver", True)
        with self.assertRaises(InvariantError):  # generation omitted
            m.verify("t", "ver", True, expected_output_hash=t["output_hash"],
                     expected_attempt=2)
        m.verify("t", "ver", True, **bind_task(t))
        self.assertEqual(m.state["tasks"]["t"]["status"], "verified")

    def test_002_engine_first_attempt_binding_required(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); t = edone(e)
            with self.assertRaises(EngineError):
                e.verify("w:a", "ver", True)
            with self.assertRaises(EngineError):
                e.verify("w:a", "ver", False, "no binding")
            e.verify("w:a", "ver", True, **bind_task(t))

    # 003 -----------------------------------------------------------------
    def test_003_emptied_or_truncated_chain_does_not_qualify(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); t = edone(e)
            p = pathlib.Path(d) / "ev.jsonl"; original = p.read_text()
            p.write_text("")  # emptied chain
            self.assertFalse(e.log.verify_chain())
            with self.assertRaises(EngineError):
                e.verify("w:a", "ver", True, **bind_task(t))
            with self.assertRaises(EngineError):  # rejection also fail-closed
                e.verify("w:a", "ver", False, "x", **bind_task(t))
            self.assertEqual(e.status()["tasks"]["w:a"]["status"], "done")
            lines = original.splitlines()
            p.write_text("\n".join(lines[:-1]) + "\n")  # truncated completion
            with self.assertRaises(EngineError):
                e.verify("w:a", "ver", True, **bind_task(t))
            p.write_text(original)
            e.verify("w:a", "ver", True, **bind_task(t))
            self.assertEqual(e.status()["tasks"]["w:a"]["status"], "verified")

    def test_003_emptied_task_evidence_does_not_qualify(self):
        m = imachine(); t = idone(m)
        m.state["tasks"]["t"]["evidence"] = []  # tamper/empty
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, **bind_task(t))

    # 004 -----------------------------------------------------------------
    def test_004_expired_worker_old_generation_same_identity(self):
        now = [1000.0]
        m = InvariantMachine(new_state(criteria=["c"]), clock=lambda: now[0])
        m.register_agent("ver", role="verifier",authority="admin"); m.register_agent("maker", role="dev"); m.submit("t", "dev")
        c1 = m.claim("t", "maker", "dev", lease_seconds=10)
        now[0] += 11
        c2 = m.claim("t", "maker", "dev")  # reassigned to SAME identity
        self.assertNotEqual(c1["lease_generation"], c2["lease_generation"])
        with self.assertRaises(InvariantError):  # expired worker invocation
            m.complete("t", "maker", {"v": 9}, evidence=PASS_EV,
                       lease_generation=c1["lease_generation"])
        with self.assertRaises(InvariantError):  # generation omitted
            m.complete("t", "maker", {"v": 9}, evidence=PASS_EV)
        m.complete("t", "maker", {"v": 1}, evidence=PASS_EV,
                   lease_generation=c2["lease_generation"])
        with tempfile.TemporaryDirectory() as d:
            e = engine(d)
            c1 = e.claim("w:a", "maker", "dev", lease_seconds=0.01)
            import time; time.sleep(0.02)
            c2 = e.claim("w:a", "maker", "dev")
            with self.assertRaises(EngineError):
                e.heartbeat("w:a", "maker", lease_generation=c1["lease_generation"])
            with self.assertRaises(EngineError):
                e.complete("w:a", "maker", {"v": 9},
                           lease_generation=c1["lease_generation"])
            e.complete("w:a", "maker", {"v": 1},
                       lease_generation=c2["lease_generation"])

    # 005 -----------------------------------------------------------------
    def test_005_provider_failure_output_not_verified(self):
        for output in ({"error": "llm_unavailable", "provider": "ollama"},
                       {"status": "FAILED", "provider": "ollama"},
                       {"result": "x", "provider": "fault-injection"},
                       {"result": "x", "provider": "unknown"}):
            m = imachine(); t = idone(m, output=output)
            with self.assertRaises(InvariantError, msg=repr(output)):
                m.verify("t", "ver", True, **bind_task(t))
            self.assertEqual(m.state["tasks"]["t"]["status"], "done")
            m.verify("t", "ver", False, "provider failure", **bind_task(t))
        with tempfile.TemporaryDirectory() as d:
            e = engine(d)
            out = LLMWorker(e, "w1", "dev", llm=FaultLLM("timeout")).run_task("w:a", "hi")
            t = e.status()["tasks"]["w:a"]
            with self.assertRaises(EngineError):
                e.verify("w:a", "ver", True, **bind_task(t))

    def test_mock_subclass_does_not_report_ollama(self):
        class SneakyMock(MockLLM):
            provider = "ollama"
        class SneakyOllama(OllamaClient):
            provider = "ollama"
            def __init__(self): pass
            def generate(self, prompt, model=None):
                return json.dumps({"result": "fake", "provider": "ollama"})
        for llm in (SneakyMock(), SneakyOllama()):
            with tempfile.TemporaryDirectory() as d:
                e = engine(d)
                out = LLMWorker(e, "w1", "dev", llm=llm).run_task("w:a", "hi")
                self.assertNotEqual(out["output"]["provider"], "ollama")
                t = e.status()["tasks"]["w:a"]
                with self.assertRaises(EngineError):  # non-qualifying execution
                    e.verify("w:a", "ver", True, **bind_task(t))

    # 006 -----------------------------------------------------------------
    def test_006_contradictory_human_flags_validator(self):
        def variant(mut):
            m = good(); mut(m); return validate(copy.deepcopy(m))
        # required in review, denied in manifest; approved flags disagree
        self.assertTrue(variant(lambda m: (
            m.update(human_approval_required=False),
            m["review"].update(human_approval_required=True),
            m["approvals"].update(human_approved=True, human_approver="ajay"),
            m["review"].update(human_approved=False))))
        # approved true in one place, false in another (required everywhere)
        self.assertTrue(variant(lambda m: (
            m.update(human_approval_required=True),
            m["approvals"].update(human_approval_required=True,
                                  human_approved=True, human_approver="ajay"),
            m["review"].update(human_approved=False))))
        # approver identity disagreement across coordinated fields
        self.assertTrue(variant(lambda m: (
            m.update(human_approval_required=True),
            m["approvals"].update(human_approved=True, human_approver="ajay",
                                  human="someone-else"))))
        # non-bool flags anywhere
        self.assertTrue(variant(lambda m: m["review"].update(human_approved="yes")))
        self.assertTrue(variant(lambda m: m["approvals"].update(
            human_approval_required=1)))
        # human approved but approver is implementer alias
        self.assertTrue(variant(lambda m: (
            m.update(human_approval_required=True, implementer_aliases=["ajay"]),
            m["approvals"].update(human_approved=True, human_approver="ajay"))))
        # consistent coordinate format passes
        m = good(); m["approvals"].update(human_approval_required=True,
                                          human_approved=True, human_approver="ajay")
        self.assertEqual(validate(m), [])

    def test_006_human_acceptance_in_atomic_operation(self):
        m = imachine(); t = idone(m, human_approval_required=True)
        with self.assertRaises(InvariantError):  # missing human acceptance
            m.verify("t", "ver", True, **bind_task(t))
        with self.assertRaises(InvariantError):  # caller downgrades requirement
            m.verify("t", "ver", True, human_approval_required=False, **bind_task(t))
        with self.assertRaises(InvariantError):  # human is maker
            m.verify("t", "ver", True, human_approver="maker",
                     human_approved=True, **bind_task(t))
        with self.assertRaises(InvariantError):  # contradictory approved flag
            m.verify("t", "ver", True, human_approver="human1",
                     human_approved=False, **bind_task(t))
        m.verify("t", "ver", True, human_approver="human1",
                 human_approved=True, **bind_task(t))
        self.assertEqual(m.state["tasks"]["t"]["status"], "verified")
        with tempfile.TemporaryDirectory() as d:
            e = engine(d, specs=[{"id": "a", "title": "A", "role": "dev",
                                  "human_approval_required": True}])
            t = edone(e)
            with self.assertRaises(EngineError):
                e.verify("w:a", "ver", True, **bind_task(t))
            e.verify("w:a", "ver", True, human_approver="human1",
                     human_approved=True, **bind_task(t))
            self.assertEqual(e.status()["tasks"]["w:a"]["status"], "verified")

    # criteria-version audit ---------------------------------------------
    def test_tampered_criteria_version_audited(self):
        m = imachine(); t = idone(m); m.verify("t", "ver", True, **bind_task(t))
        for tamper in (lambda s: s.update(criteria_version=99),
                       lambda s: s["tasks"]["t"].update(criteria_version=99),
                       lambda s: s.update(criteria_version="1"),
                       lambda s: s.update(criteria_version=True)):
            state = m.to_dict(); tamper(state)
            self.assertIn("I09", {c for c, _ in check_state(state, now=1000)})
        # validator: string/bool/duplicate-disagreeing criteria versions
        for mut in (lambda m: (m["acceptance_criteria"].update(criteria_version=1),
                               m["evidence"][0].update(criteria_version=1.0)),
                    lambda m: (m.update(criteria_version=2),
                               m["acceptance_criteria"].update(criteria_version=1)),
                    lambda m: (m["acceptance_criteria"].update(criteria_version=1, version=2)),
                    lambda m: (m["acceptance_criteria"].update(criteria_version=True),
                               m["evidence"][0].update(criteria_version=True),
                               m["review"].update(criteria_version=True))):
            mm = good(); mut(mm); self.assertTrue(validate(copy.deepcopy(mm)))

    # mutation classification ---------------------------------------------
    def test_mutation_classification_reason_specific(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d); (root / "mod.py").write_text(
                "def f():\n    return True\n")
            def mut(mid, old, new, probe=None, file="mod.py"):
                return {"id": mid, "file": file, "old": old, "new": new,
                        "probe": probe or f'from mod import f\nassert f(), "PROBE_ASSERT:{mid}"\n'}
            cases = [
                mut("killed", "return True", "return False"),
                mut("survived", "return True", "return True"),
                mut("invalid-anchor", "return Missing", "return False"),
                mut("invalid-syntax", "return True", "return ("),
                mut("error-original", "return True", "return False",
                    probe="assert False, 'probe broken'\n"),
                mut("error-harness", "return True", "return undefined_name"),
                mut("timeout", "return True", "return False",
                    probe="import time; time.sleep(5)\n"),
                mut("not-run", "return True", "return False", file="missing.py"),
            ]
            results = {r["id"]: r for r in mutation_check.run(root, cases, timeout=0.3)}
            expect = {"killed": "KILLED", "survived": "SURVIVED",
                      "invalid-anchor": "INVALID", "invalid-syntax": "INVALID",
                      "error-original": "ERROR", "error-harness": "ERROR",
                      "timeout": "TIMEOUT", "not-run": "NOT_RUN"}
            for mid, status in expect.items():
                self.assertEqual(results[mid]["status"], status, results[mid])
                self.assertTrue(results[mid].get("reason"), results[mid])
            self.assertFalse(results["not-run"]["mutant_executed"])
            self.assertFalse(results["error-original"]["mutant_executed"])

if __name__ == "__main__":
    unittest.main()
