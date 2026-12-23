# REV031-001 label only: exact definition UNAVAILABLE (pending
# intake); closure NOT claimed. Provisional contract-freeze class
# probe: forged state tasks/workflows, frozen identity mutation,
# dep-namespace swap, criteria v1 weakening / v2->v1 downgrade
# confirmation replay, spec alias drops, and quality-gate manifest
# contract hash/ghost-dep/post-hoc/gate enforcement.
import copy, json, pathlib, sys, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.engine import Engine, EngineError, acceptance_binding
from aura.invariants import _hash, _criteria_binding
from quality_gate import validate
from test_quality_gate import good

EV = [{"result": "PASS", "dependency_mode": "real",
       "command": "make test", "exit_code": 0, "success": True}]
SPEC = {"id": "work", "title": "Do work", "role": "dev",
        "acceptance_criteria": ["must be correct"]}


def base(d, specs=None):
    e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
    e.register_agent("ver", role="verifier", authority="admin")
    e.register_agent("maker", role="dev")
    e.register_agent("boss", role="human", authority="admin")
    e.submit_workflow("w", specs or [dict(SPEC)])
    return e


def mutate(d, fn):
    p = pathlib.Path(d) / "s.json"
    s = json.loads(p.read_text()); fn(s)
    p.write_text(json.dumps(s, indent=2, sort_keys=True))


def reload_engine(d):
    return Engine(f"{d}/s.json", f"{d}/ev.jsonl")


class Rev031EngineFreeze(unittest.TestCase):
    def test_positive_control_full_flow(self):
        with tempfile.TemporaryDirectory() as d:
            e = base(d)
            c = e.claim("w:work", "maker", "dev")
            o = e.complete("w:work", "maker", {"r": 1}, evidence=EV,
                           lease_generation=c["lease_generation"])
            r = reload_engine(d).verify("w:work", "ver", True,
                                        **acceptance_binding(o))
            self.assertEqual(r["status"], "verified")

    def test_forged_task_never_claims_or_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            base(d)
            def forge(s):
                t = copy.deepcopy(s["tasks"]["w:work"])
                t["id"] = "w:forged"
                s["tasks"]["w:forged"] = t
                s["workflows"]["w"].append("w:forged")
            mutate(d, forge)
            with self.assertRaises(EngineError):
                reload_engine(d).claim("w:forged", "maker", "dev")

    def test_forged_workflow_and_deleted_workflow(self):
        for fn in (lambda s: s.__setitem__("workflows", {}),
                   lambda s: s["workflows"].__setitem__("evil", [])):
            with tempfile.TemporaryDirectory() as d:
                base(d); mutate(d, fn)
                with self.assertRaises(EngineError):
                    reload_engine(d)

    def test_frozen_identity_mutation(self):
        for key, val in (("role", "verifier"), ("title", "renamed"),
                         ("contract_id", "other")):
            with tempfile.TemporaryDirectory() as d:
                base(d)
                mutate(d, lambda s, k=key, v=val:
                       s["tasks"]["w:work"].__setitem__(k, v))
                with self.assertRaises(EngineError, msg=key):
                    reload_engine(d)

    def test_dep_namespace_swap(self):
        with tempfile.TemporaryDirectory() as d:
            e = base(d, [dict(SPEC, id="a"),
                         dict(SPEC, id="b", deps=["a"])])
            e.submit_workflow("x", [dict(SPEC, id="a")])
            c = e.claim("x:a", "maker", "dev")
            o = e.complete("x:a", "maker", {"r": 1}, evidence=EV,
                           lease_generation=c["lease_generation"])
            e.verify("x:a", "ver", True, **acceptance_binding(o))
            mutate(d, lambda s: s["tasks"]["w:b"].__setitem__(
                "deps", ["x:a"]))
            with self.assertRaises(EngineError):
                reload_engine(d).claim("w:b", "maker", "dev")

    def test_criteria_v1_silent_weaken(self):
        with tempfile.TemporaryDirectory() as d:
            base(d)
            def weaken(s):
                s["criteria"] = ["weakened"]
                s["criteria_hash"] = _hash(s["criteria"])
                s["criteria_binding"] = _criteria_binding(
                    s["criteria"], 1)
                s["tasks"]["w:work"]["criteria_hash"] = \
                    s["criteria_hash"]
            mutate(d, weaken)
            with self.assertRaises(EngineError):
                reload_engine(d).claim("w:work", "maker", "dev")

    def test_criteria_downgrade_confirmation_replay(self):
        with tempfile.TemporaryDirectory() as d:
            e = base(d, [dict(SPEC, confirmation_required=True)])
            t = e.status()["tasks"]["w:work"]
            e.record_confirmation(
                "w:work", "boss", "ok v1", confirmed=True,
                expected_contract_hash=t["task_contract_hash"],
                expected_criteria_hash=e.state["criteria_hash"],
                expected_criteria_version=1)
            self.assertEqual(
                e.change_criteria(["stricter"], reviewed_by="ver"), 2)
            with self.assertRaises(EngineError):
                e.claim("w:work", "maker", "dev")
            def downgrade(s):
                s["criteria"] = []; s["criteria_version"] = 1
                s["criteria_hash"] = _hash([])
                s["criteria_binding"] = _criteria_binding([], 1)
                s["tasks"]["w:work"].update(
                    criteria_hash=s["criteria_hash"],
                    criteria_version=1, stale_criteria=False)
            mutate(d, downgrade)
            with self.assertRaises(EngineError):
                reload_engine(d).claim("w:work", "maker", "dev")

    def test_spec_alias_declarations_fail_closed(self):
        for extra in ({"human_approval": True},
                      {"approval_required": True},
                      {"must_confirm": True},
                      {"outputs": ["a.txt"]},
                      {"deliverables": ["a.txt"]},
                      {"unknown_requirement": "must do Y"}):
            with tempfile.TemporaryDirectory() as d:
                e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
                e.register_agent("maker", role="dev")
                with self.assertRaises(EngineError, msg=str(extra)):
                    e.submit_workflow("w", [dict(SPEC, **extra)])


class Rev031QualityGateFreeze(unittest.TestCase):
    def codes(self, m):
        return [c for c, _ in validate(m)]

    def test_baseline_good_passes(self):
        self.assertEqual(validate(copy.deepcopy(good())), [])

    def test_contract_hash_mismatch(self):
        m = copy.deepcopy(good())
        m["task_contract"] = {"version": 1,
                              "acceptance_criteria": ["strict"],
                              "deps": []}
        m["task_contract_hash"] = "0" * 64
        self.assertIn("REV031-001", self.codes(m))
        m["task_contract_hash"] = _hash(m["task_contract"])
        self.assertNotIn("REV031-001", self.codes(m))

    def test_ghost_contract_dep_and_posthoc_declared_at(self):
        m = copy.deepcopy(good())
        m["task_contract"] = {"version": 1,
                              "acceptance_criteria": ["x"],
                              "deps": ["ghost"]}
        m["task_contract_hash"] = _hash(m["task_contract"])
        self.assertIn("REV031-001", self.codes(m))
        m = copy.deepcopy(good())
        m["task_contract"] = {"version": 1,
                              "acceptance_criteria": ["x"], "deps": [],
                              "declared_at": "2999-01-01T00:00:00Z"}
        m["task_contract_hash"] = _hash(m["task_contract"])
        self.assertIn("REV031-001", self.codes(m))

    def test_contract_gates_enforced(self):
        m = copy.deepcopy(good())
        m["claims"][0]["task_contract"] = {
            "version": 1, "acceptance_criteria": ["strict"],
            "human_approval_required": True,
            "confirmation_required": True, "deps": []}
        m["claims"][0]["task_contract_hash"] = _hash(
            m["claims"][0]["task_contract"])
        self.assertIn("REV031-001", self.codes(m))
        # satisfied gates: human record + bound confirmation
        m["approvals"].update(human="ajay", human_approved=True)
        m["confirmations"] = [{
            "confirmed": True,
            "task_contract_hash":
                m["claims"][0]["task_contract_hash"]}]
        self.assertNotIn("REV031-001", self.codes(m))


if __name__ == "__main__":
    unittest.main()
