# Dependency-detection class probe (exact REV030-001 definition
# unavailable, not invented, no closure claimed).
# Failing-before at 5d10f81: see
# evidence/dep-detection-failing-before.txt -- GO manifest with
# unverified/missing/self/circular/alias/malformed task deps all
# CLEAN (F28 saw only exact deps/active statuses, last-duplicate
# resolution); alias spec deps dropped by Engine, string/dict deps
# reinterpreted; dynamic imports undetected by dependency_check.
import copy, pathlib, sys, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
import dependency_check
from quality_gate import validate
from test_quality_gate import good

CODE = "F28"


def codes(m):
    return {c for c, _ in validate(copy.deepcopy(m))}


def graph(tasks, extra=None):
    m = good()
    m["tasks"] = tasks
    if extra:
        extra(m)
    return m


VER = {"id": "a", "status": "verified", "deps": []}
PEND = {"id": "a", "status": "pending", "deps": []}


class TaskGraphDetection(unittest.TestCase):
    def test_positive_controls_clean(self):
        self.assertEqual(validate(graph(
            [VER, {"id": "b", "status": "verified",
                   "deps": ["a"]}])), [])
        # qualified identity resolves to its own workflow only
        self.assertEqual(validate(graph([
            {"id": "a", "workflow_id": "wf1", "status": "verified",
             "deps": []},
            {"id": "b", "workflow_id": "wf1", "status": "verified",
             "deps": ["wf1:a"]}])), [])
        # pending dependent on pending dep is honest, not a bypass
        self.assertNotIn(CODE, codes(graph(
            [PEND, {"id": "b", "status": "pending",
                    "deps": ["a"]}])))

    def test_unverified_missing_superseded_deps(self):
        for dep_task in (PEND,
                         {"id": "a", "status": "superseded",
                          "deps": []},
                         {"id": "a", "status": "cancelled",
                          "claimed_status": "verified", "deps": []},
                         {"id": "a", "status": "VERIFIED",
                          "deps": []},
                         dict(VER, superseded=True),
                         dict(VER, stale_criteria=True),
                         dict(VER, stale_artifact=True),
                         dict(VER, project="OTHER"),
                         dict(VER, commit="old999"),
                         dict(VER, claim_id="C-OTHER")):
            m = graph([dep_task, {"id": "b", "status": "verified",
                                  "deps": ["a"]}])
            self.assertIn(CODE, codes(m), dep_task)
        self.assertIn(CODE, codes(graph(
            [{"id": "b", "status": "verified", "deps": ["ghost"]}])))
        # wrong-workflow qualified dep; suffix never resolves
        self.assertIn(CODE, codes(graph([
            {"id": "a", "workflow_id": "wf2", "status": "verified",
             "deps": []},
            {"id": "b", "workflow_id": "wf1", "status": "verified",
             "deps": ["wf1:a"]}])))
        self.assertIn(CODE, codes(graph([
            {"id": "wf1:a", "status": "verified", "deps": []},
            {"id": "b", "status": "verified", "deps": ["a"]}])))
        # duplicate short id across workflows: ambiguous, the
        # verified copy never masks the pending one (either order)
        for tasks in (
                [{"id": "a", "workflow_id": "wf1",
                  "status": "pending", "deps": []},
                 {"id": "a", "workflow_id": "wf2",
                  "status": "verified", "deps": []}],
                [{"id": "a", "workflow_id": "wf2",
                  "status": "verified", "deps": []},
                 {"id": "a", "workflow_id": "wf1",
                  "status": "pending", "deps": []}]):
            self.assertIn(CODE, codes(graph(tasks + [
                {"id": "b", "workflow_id": "wf1",
                 "status": "verified", "deps": ["a"]}])))

    def test_self_cycle_and_status_case(self):
        self.assertIn(CODE, codes(graph(
            [{"id": "b", "status": "verified", "deps": ["b"]}])))
        self.assertIn(CODE, codes(graph([
            {"id": "a", "status": "verified", "deps": ["b"]},
            {"id": "b", "status": "verified", "deps": ["a"]}])))
        self.assertIn(CODE, codes(graph([
            {"id": "a", "status": "pending", "deps": ["b"]},
            {"id": "b", "status": "pending", "deps": ["a"]}])))
        # case-variant active status must not hide the dependent
        self.assertIn(CODE, codes(graph(
            [PEND, {"id": "b", "status": "VERIFIED",
                    "deps": ["a"]}])))

    def test_alias_and_malformed_declarations(self):
        for key in ("dependencies", "depends_on", "dependsOn",
                    "Deps", "prerequisites"):
            self.assertIn(CODE, codes(graph(
                [PEND, {"id": "b", "status": "verified",
                        key: ["a"]}])), key)
        self.assertIn(CODE, codes(graph(
            [PEND, {"id": "b", "status": "verified", "deps": [],
                    "execution": {"deps": ["a"]}}])))
        # alias lists that disagree are ambiguous identity
        self.assertIn(CODE, codes(graph(
            [VER, {"id": "b", "status": "verified", "deps": ["a"],
                   "dependencies": []}])))
        for bad in ("a", ["a", "a"], [" a "], [1], [None], [""],
                    [{"id": "a"}], {"a": 1}):
            self.assertIn(CODE, codes(graph(
                [VER, {"id": "b", "status": "verified",
                       "deps": bad}])), repr(bad))

    def test_claim_and_manifest_deps(self):
        self.assertIn(CODE, codes(graph(
            [], lambda m: m["claims"][0].update(deps=["ghost"]))))
        self.assertIn(CODE, codes(graph(
            [PEND], lambda m: m["claims"][0].update(deps=["a"]))))
        self.assertIn(CODE, codes(graph(
            [PEND], lambda m: m["claims"][0].update(
                dependencies=["a"]))))
        self.assertIn(CODE, codes(graph(
            [], lambda m: m["claims"][0].update(deps=["C1"]))))
        self.assertIn(CODE, codes(graph(
            [], lambda m: m["claims"][0].update(deps="ghost"))))
        self.assertIn(CODE, codes(graph(
            [], lambda m: m.update(deps=["ghost"]))))
        # PASS claim on a verified dep stays clean
        self.assertNotIn(CODE, codes(graph(
            [VER], lambda m: m["claims"][0].update(deps=["a"]))))


class ImportDetection(unittest.TestCase):
    def check(self, files):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            for rel, text in files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
            return dependency_check.check(root)

    def test_dynamic_imports_detected(self):
        for src in ("x = __import__('aura.llm')\n",
                    "import importlib\n"
                    "x = importlib.import_module('aura.llm')\n",
                    "import importlib\n"
                    "x = importlib.import_module('aura' + '.llm')\n",
                    "exec('import aura.llm')\n",
                    "from . import llm\n"):
            v = self.check({"src/aura/invariants.py": src})
            self.assertTrue(v, src)
        v = self.check({"src/aura/engine.py":
                        "import importlib\n"
                        "x = importlib.import_module('requests')\n"})
        self.assertIn("non-stdlib requests", str(v))
        v = self.check({"src/aura/invariants.py":
                        "x = __import__(name)\n"})
        self.assertIn("non-constant", str(v))

    def test_subdirs_and_attribute_dependency(self):
        v = self.check({"src/aura/sub/evil.py": "import requests\n"})
        self.assertIn("non-stdlib requests", str(v))
        v = self.check({"tools/engineering/sub/evil.py":
                        "import aura.llm\n"})
        self.assertIn("must not import aura", str(v))
        v = self.check({"src/aura/engine.py":
                        "import aura\nx = aura.llm\n"})
        self.assertIn("must not import aura.llm", str(v))


class EngineSpecDeps(unittest.TestCase):
    def submit(self, specs):
        sys.path.insert(0, str(ROOT / "src"))
        from aura.engine import Engine
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        p = pathlib.Path(d.name)
        e = Engine(p / "s.json", p / "ev.jsonl")
        return e, e.submit_workflow("wf", specs)

    def test_alias_deps_honoured_not_dropped(self):
        for key in ("dependencies", "depends_on", "dependsOn",
                    "Deps", "prerequisites"):
            e, ids = self.submit([
                {"id": "a", "title": "A", "role": "dev"},
                {"id": "b", "title": "B", "role": "dev",
                 key: ["a"]}])
            self.assertEqual(e.state["tasks"]["wf:b"]["deps"],
                             ["wf:a"], key)

    def test_malformed_deps_fail_closed(self):
        sys.path.insert(0, str(ROOT / "src"))
        from aura.engine import EngineError
        for bad in ("a", "ac", {"a": 1}, ["a", "a"], [1], [None]):
            with self.assertRaises(EngineError, msg=repr(bad)):
                self.submit([
                    {"id": "a", "title": "A", "role": "dev"},
                    {"id": "c", "title": "C", "role": "dev"},
                    {"id": "b", "title": "B", "role": "dev",
                     "deps": bad}])
        with self.assertRaises(EngineError):  # aliases disagree
            self.submit([
                {"id": "a", "title": "A", "role": "dev"},
                {"id": "b", "title": "B", "role": "dev",
                 "deps": ["a"], "dependencies": []}])

    def test_invariants_dup_self_deps_rejected(self):
        sys.path.insert(0, str(ROOT / "src"))
        from aura.invariants import InvariantMachine, InvariantError, new_state
        m = InvariantMachine(new_state())
        m.submit("a", "eng")
        with self.assertRaises(InvariantError):
            m.submit("b", "eng", deps=["a", "a"])
        with self.assertRaises(InvariantError):
            m.submit("b", "eng", deps=["b"])


if __name__ == "__main__":
    unittest.main()
