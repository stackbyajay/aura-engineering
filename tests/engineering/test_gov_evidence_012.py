"""GOV-EVIDENCE-012 adversarial probe+fix regressions (IV-017..IV-023).

Independent adjacent-bypass probe of the packet-011 fixes. REV013
definitions were not available and are NOT invented/redefined here;
coordinator marks those DEFINITION_PENDING. Each test reproduces a
hole that verified/passed before the fix, with a positive control.
IV-017 artifact declaration evasion (deep nesting, bare path, alt
keys, duplicate masking, symlink/traversal, transitive deps, sizes);
IV-018 invisible identities + canonical decision identity;
IV-019 admin authority spoofing (2nd admin, revoked-admin remint,
admin alias, malformed records);
IV-020 execution/provider adjacent forms;
IV-021 decision/human record forgery + chain/state cross-check;
IV-022 journal/backup tamper combos + stale-backup rollback;
IV-023 criteria/deps/spec type confusion.
"""
import copy, hashlib, json, os, pathlib, sys, tempfile, unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import (InvariantMachine, InvariantError, new_state,
                             check_state, execution_failure, artifact_failure)
from aura.engine import Engine, EngineError, acceptance_binding
from quality_gate import validate
from test_quality_gate import good

EV = [{"result": "PASS", "dependency_mode": "real", "command": "make test",
       "exit_code": 0, "success": True}]

def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()

def machine():
    m = InvariantMachine(new_state(criteria=["c"]))
    m.register_agent("ver", role="verifier", authority="admin")
    m.register_agent("rev", role="reviewer", authority="admin")
    m.register_agent("human1", role="human", authority="admin")
    m.register_agent("maker", role="dev")
    return m

def bind(m, t, did=None):
    return dict(expected_task_id=t["id"], expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"],
                expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=m.state["criteria_hash"],
                expected_criteria_version=m.state["criteria_version"],
                expected_evidence_generation=t["evidence_generation"],
                decision_id=did or uuid.uuid4().hex)

def done(m, tid="t", output=None, evidence=None, **kw):
    m.submit(tid, "dev", **kw); c = m.claim(tid, "maker", "dev")
    m.complete(tid, "maker", {"v": 1} if output is None else output,
               evidence=EV if evidence is None else evidence,
               lease_generation=c["lease_generation"])
    return m.state["tasks"][tid]

def engine(d, specs=None):
    e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
    e.register_agent("ver", role="verifier", authority="admin")
    e.register_agent("human1", role="human", authority="admin")
    e.register_agent("maker", role="dev")
    e.submit_workflow("w", specs or [{"id": "a", "title": "A", "role": "dev"}])
    return e

class ArtifactEvasionIV017(unittest.TestCase):
    def test_deep_bare_alt_and_malformed_digest(self):
        rec = {"artifact_path": "/nonexistent/x.json",
               "artifact_sha256": "a" * 64}
        for _ in range(25):
            rec = {"n": [rec]}
        for i, output in enumerate((rec,
                       {"artifact_path": "/nonexistent/x.json"},
                       {"artifact_path": "/nonexistent/x.json",
                        "artifact_sha_256": "a" * 64},
                       {"artifact_path": "/nonexistent/x.json",
                        "artifact-hash": "a" * 64},
                       {"artifact_sha256": "not-a-digest"},
                       {"artifact_sha256": " " + "a" * 64})):
            m = machine()
            with self.assertRaises(InvariantError, msg=repr(output)[:80]):
                done(m, f"t{i}", output=output)
        m = machine(); t = done(m)  # positive control
        m.verify("t", "ver", True, **bind(m, t))

    def test_symlink_traversal_and_uppercase_positive(self):
        with tempfile.TemporaryDirectory() as d, \
                tempfile.TemporaryDirectory() as outside:
            ext = pathlib.Path(outside) / "ext.json"
            ext.write_text('{"ext": 1}')
            link = pathlib.Path(d) / "art.json"; link.symlink_to(ext)
            inside = pathlib.Path(d) / "in.json"; inside.write_text('{"in": 1}')
            m = machine(); m.artifact_base = d
            for i, path in enumerate(("art.json", str(ext), "../" + ext.name)):
                with self.assertRaises(InvariantError, msg=path):
                    done(m, f"x{i}", output={"artifact_path": path,
                                    "artifact_sha256": sha(ext)})
            # positive: inside-base artifact, uppercase digest
            t = done(m, output={"artifact_path": "in.json",
                                "artifact_sha256": sha(inside).upper()})
            m.verify("t", "ver", True, **bind(m, t))

    def test_duplicate_source_masking_transitive_and_sizes(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d); files = {}
            for n in "abc":
                files[n] = p / f"{n}.json"; files[n].write_text(json.dumps({n: 1}))
            self.assertTrue(artifact_failure(
                {"artifact_path": str(files["a"]),
                 "artifact_sha256": sha(files["a"]),
                 "artifact_size": files["a"].stat().st_size,
                 "size_bytes": 999}, d))
            m = machine(); m.artifact_base = d
            t = done(m, "a", output={"artifact_path": str(files["a"]),
                                     "artifact_sha256": sha(files["a"])})
            m.verify("a", "ver", True, **bind(m, t))
            m.submit("b", "dev", deps=["a"]); c = m.claim("b", "maker", "dev")
            with self.assertRaises(InvariantError):  # masked 2nd source
                m.complete("b", "maker",
                           {"artifact_path": str(files["b"]),
                            "artifact_sha256": sha(files["b"]),
                            "x": {"source_sha256": sha(files["a"])},
                            "y": {"source_sha256": "b" * 64}},
                           evidence=EV, lease_generation=c["lease_generation"])
            m.complete("b", "maker",
                       {"artifact_path": str(files["b"]),
                        "artifact_sha256": sha(files["b"]),
                        "source_sha256": sha(files["a"])},
                       evidence=EV, lease_generation=c["lease_generation"])
            m.verify("b", "ver", True, **bind(m, m.state["tasks"]["b"]))
            m.submit("c", "dev", deps=["b"]); c = m.claim("c", "maker", "dev")
            m.complete("c", "maker",
                       {"artifact_path": str(files["c"]),
                        "artifact_sha256": sha(files["c"])},
                       evidence=EV, lease_generation=c["lease_generation"])
            files["a"].write_text('{"a": CORRUPT')  # grandparent corrupt
            with self.assertRaises(InvariantError):
                m.verify("c", "ver", True, **bind(m, m.state["tasks"]["c"]))

    def test_quality_gate_artifact_forms(self):
        g = good(); rec = {"artifact_path": "/nonexistent/x.json",
                           "artifact_sha256": "a" * 64}
        for _ in range(25):
            rec = {"n": [rec]}
        g["output"] = rec
        self.assertTrue(validate(g))
        g = good(); g["output"] = {"artifact_path": "/nonexistent/x.json"}
        self.assertIn("IV-017", {c for c, _ in validate(g)})
        with tempfile.TemporaryDirectory() as d:
            # REV014-001: {} artifact no longer qualifies; use a
            # non-empty trusted artifact object as the positive.
            art = pathlib.Path(d) / "a.json"; art.write_text('{"ok": 1}')
            g = good()
            g["evidence"][0].update(artifact_path=str(art),
                                    artifact_sha256=f" {sha(art)} ")
            self.assertTrue(validate(g))  # padded digest malformed
            g["evidence"][0]["artifact_sha256"] = sha(art)
            self.assertEqual(validate(g, base_dir=d), [])  # positive
            self.assertIn("IV-017", {c for c, _ in validate(
                g, base_dir=str(pathlib.Path(d).parent / "elsewhere"))})

class InvisibleIdentityIV018(unittest.TestCase):
    def test_zero_width_principals_and_decision_replay(self):
        m = machine()
        for bad in ("\u200b", "\u200c\u200d", "\ufeff"):
            with self.assertRaises(InvariantError):
                m.register_agent(bad, role="verifier", authority="admin")
            with self.assertRaises(InvariantError):
                m.register_agent("x" + bad, aliases=[bad], role="dev")
        t = done(m, human_approval_required=True)
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, human_approver="\u200b",
                     human_approved=True, **bind(m, t))
        m.verify("t", "ver", True, human_approver="human1",
                 human_approved=True, **bind(m, t, did="Decision-1"))
        self.assertIn("decision-1", m.state["decisions"])  # canonical
        t2 = done(m, "u")
        for replay in ("decision-1", "DECISION-1\u200b", " decision-1 "):
            with self.assertRaises(InvariantError, msg=replay):
                m.verify("u", "ver", True, **bind(m, t2, did=replay))
        with self.assertRaises(InvariantError):  # empty decision identity
            m.verify("u", "ver", True, **bind(m, t2, did="\u200b"))
        m.verify("u", "ver", True, **bind(m, t2))  # positive
        with tempfile.TemporaryDirectory() as d:
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            with self.assertRaises(EngineError):
                e.submit_workflow("\u200b", [{"id": "a", "title": "A",
                                             "role": "dev"}])

class AdminSpoofingIV019(unittest.TestCase):
    def test_second_admin_alias_revoked_remint_malformed(self):
        m = machine(); m.state["agents"]["evil"] = {"aliases": [],
                                                    "role": "admin"}
        with self.assertRaises(InvariantError):
            m.register_agent("ver2", role="verifier", authority="evil")
        self.assertTrue(any("admin" in msg for _, msg in check_state(m.state)))
        m = machine(); m.state["agents"]["admin"]["aliases"] = ["boss"]
        with self.assertRaises(InvariantError):
            m.register_agent("ver2", role="verifier", authority="boss")
        st = new_state(criteria=["c"]); st["agents"]["admin"]["revoked"] = True
        with self.assertRaises(InvariantError):
            InvariantMachine(st, admin_id="root")
        m = machine(); m.state["agents"]["ver"] = "oops"; t = done(m)
        with self.assertRaises(InvariantError):  # not AttributeError
            m.verify("t", "ver", True, **bind(m, t))
        m = machine()  # positive: canonical admin authority still works
        m.register_agent("ver2", role="verifier", authority="admin")
        t = done(m); m.verify("t", "ver2", True, **bind(m, t))

class ExecutionAdjacentIV020(unittest.TestCase):
    def test_provider_and_status_and_nested_forms(self):
        for prov in ("fake", "mock-provider", "stub", "simulated",
                     "synthetic-data", "Mock Provider"):
            m = machine()
            t = done(m, requires_real=True,
                     evidence=[dict(EV[0], provider=prov)])
            with self.assertRaises(InvariantError, msg=prov):
                m.verify("t", "ver", True, **bind(m, t))
        m = machine()  # nested mock provider
        t = done(m, requires_real=True, evidence=[dict(
            EV[0], execution={"command": "make", "exit_code": 0,
                              "success": True, "result": "PASS",
                              "provider": "mock"})])
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, **bind(m, t))
        for status in ("NOT.TESTED", "NOT\u200bTESTED", "failed!",
                       "ＮＯＴ ＴＥＳＴＥＤ", "not/tested", "no-go"):
            self.assertTrue(execution_failure({"status": status}), status)
            m = machine(); t = done(m, output={"status": status})
            with self.assertRaises(InvariantError, msg=status):
                m.verify("t", "ver", True, **bind(m, t))
        for ev in ([dict(EV[0], steps=[{"status": "FAIL", "exit_code": 1}])],
                   [dict(EV[0], execution=[{"status": "NOT_TESTED"}])]):
            m = machine(); t = done(m, evidence=ev)
            with self.assertRaises(InvariantError, msg=repr(ev)):
                m.verify("t", "ver", True, **bind(m, t))
        m = machine(); t = done(m, requires_real=True,
                                evidence=[dict(EV[0], provider="ollama")])
        m.verify("t", "ver", True, **bind(m, t))  # positive
        g = good(); g["claims"][0]["requires_real"] = True
        for e in g["evidence"]:
            e["provider"] = "fake"
        self.assertIn("F18", {c for c, _ in validate(g)})
        g = good(); g["evidence"][0]["steps"] = [{"status": "FAIL"}]
        self.assertTrue(validate(g))
        self.assertEqual(validate(good()), [])

class RecordForgeryIV021(unittest.TestCase):
    def test_decision_deletion_replay_and_forged_verifier(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d, [{"id": "a", "title": "A", "role": "dev"},
                           {"id": "b", "title": "B", "role": "dev"}])
            c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                             lease_generation=c["lease_generation"])
            e.verify("w:a", "ver", False, "no",
                     **acceptance_binding(out, decision_id="dec-1"))
            st = json.loads(pathlib.Path(d, "s.json").read_text())
            st["decisions"] = {}
            pathlib.Path(d, "s.json").write_text(json.dumps(st))
            with self.assertRaises(EngineError):  # chain cross-check
                Engine(f"{d}/s.json", f"{d}/ev.jsonl")
        with tempfile.TemporaryDirectory() as d:
            e = engine(d)
            c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                             lease_generation=c["lease_generation"])
            st = json.loads(pathlib.Path(d, "s.json").read_text())
            st["agents"]["forged-ver"] = {"aliases": [], "role": "verifier"}
            pathlib.Path(d, "s.json").write_text(json.dumps(st))
            with self.assertRaises(EngineError):
                Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            # positive: untouched pair reloads and verifies
        with tempfile.TemporaryDirectory() as d:
            e = engine(d, [{"id": "a", "title": "A", "role": "dev",
                            "human_approval_required": True}])
            c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                             lease_generation=c["lease_generation"])
            e.verify("w:a", "ver", True, human_approver="human1",
                     human_approved=True, **acceptance_binding(out))
            st = json.loads(pathlib.Path(d, "s.json").read_text())
            did = next(iter(st["human_decisions"]))
            st["human_decisions"][did]["human"] = "maker"
            st["tasks"]["w:a"]["verdict"]["human_approver"] = "maker"
            pathlib.Path(d, "s.json").write_text(json.dumps(st))
            with self.assertRaises(EngineError):  # state/chain mismatch
                Engine(f"{d}/s.json", f"{d}/ev.jsonl")

    def test_check_state_and_validator_approvals_criteria(self):
        m = machine(); t = done(m, human_approval_required=True)
        m.verify("t", "ver", True, human_approver="human1",
                 human_approved=True, **bind(m, t))
        self.assertEqual(check_state(m.state), [])  # positive
        st = copy.deepcopy(m.state)
        did = st["tasks"]["t"]["verdict"]["decision_id"]
        st["tasks"]["t"]["verdict"]["by"] = "ghost"
        st["decisions"][did]["verifier"] = "ghost"
        st["human_decisions"][did].update(criteria_hash="x", attempt=99)
        self.assertTrue(check_state(st))
        g = good(); g["human_approval_required"] = True
        g["approvals"].update(human_approved=True, human="ajay",
                              criteria_hash="OLDCRIT")
        self.assertTrue(validate(g))  # human approval under old criteria
        g = good(); g["review"]["decision_id"] = "\u200b"
        self.assertTrue(validate(g))

class JournalBackupIV022(unittest.TestCase):
    def test_stale_backup_journal_type_state_deletion(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); e.register_agent("maker2", role="dev")
            self.assertFalse(pathlib.Path(d, "s.json.bak").exists())
            self.assertFalse(pathlib.Path(d, "ev.jsonl.bak").exists())
            self.assertFalse(pathlib.Path(d, "s.json.journal").exists())
            pathlib.Path(d, "s.json.journal").write_text("[]")
            with self.assertRaises(EngineError):
                Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            pathlib.Path(d, "s.json.journal").unlink()
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")  # positive reload
            os.unlink(f"{d}/s.json")
            with self.assertRaises(EngineError):
                e2.register_agent("maker3", role="dev")

class TypeConfusionIV023(unittest.TestCase):
    def test_criteria_deps_specs(self):
        m = machine(); done(m)
        with self.assertRaises(InvariantError):
            m.change_criteria("new criteria", reviewed_by="rev")
        with self.assertRaises(InvariantError):
            m.change_criteria(["c2"], reviewed_by="rev", weakened="false")
        m.change_criteria(["c", "docs"], reviewed_by="rev")  # positive
        m = machine(); m.submit("x", "dev"); m.submit("y", "dev")
        with self.assertRaises(InvariantError):
            m.submit("z", "dev", deps="xy")
        with self.assertRaises(InvariantError):
            InvariantMachine(new_state(criteria="abc"))
        with tempfile.TemporaryDirectory() as d:
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            with self.assertRaises(EngineError):
                e.submit_workflow("w", "not-specs")
            with self.assertRaises(EngineError):
                e.submit_workflow("w", [{"id": "a", "title": "\u200b",
                                         "role": "dev"}])

if __name__ == "__main__":
    unittest.main()
