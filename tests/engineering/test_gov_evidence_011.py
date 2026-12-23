"""GOV-EVIDENCE-011 regressions (GOV-REV-012 74/100 + canonical
REV009-005/REV010-001..007 remaining). Exact IDs, not redefined:
REV012-001 corrupted analysis artifact receives final verification;
REV012-002 summary declares analysis digest as its own artifact_sha256;
REV012-003 registry handled by sibling (not edited here).
Canonical: five-field V1 binding after criteria change; command
success without exit_code / spaced NOT TESTED / exit-zero without
identity; provider=mock satisfies real; combined dir-sync+rollback
failure bricks restart; no persisted unique human-decision record;
privileged verifier via ordinary interface; PROBE_ASSERT:wrong
credited KILLED; independent verifier success on fixture-prep failure.
"""
import hashlib, json, os, pathlib, subprocess, sys, tempfile, unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import (InvariantMachine, InvariantError, new_state,
                             check_state, execution_failure)
from aura.engine import Engine, EngineError, acceptance_binding
from quality_gate import validate
from test_quality_gate import good
import mutation_check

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

def bind(m, t):
    return dict(expected_task_id=t["id"], expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"],
                expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=m.state["criteria_hash"],
                expected_criteria_version=m.state["criteria_version"],
                expected_evidence_generation=t["evidence_generation"],
                decision_id=uuid.uuid4().hex)

def done(m, tid="t", evidence=None, output=None, **kw):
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

class ArtifactIdentity(unittest.TestCase):
    def _workflow(self, d):
        p = pathlib.Path(d)
        analysis = p / "analysis.json"
        analysis.write_text(json.dumps({"findings": ["f1"], "score": 74}))
        summary = p / "summary.json"
        summary.write_text(json.dumps({"summary": "ok"}))
        e = engine(d, [{"id": "analysis", "title": "A", "role": "dev"},
                       {"id": "summary", "title": "S", "role": "dev",
                        "deps": ["analysis"],
                        "required_outputs": [{"name": "summary",
                                              "fields": ["summary"]}]}])
        c = e.claim("w:analysis", "maker", "dev")
        out = e.complete("w:analysis", "maker",
                         {"artifact_path": str(analysis),
                          "artifact_sha256": sha(analysis)},
                         evidence=[dict(EV[0], artifact_sha256=sha(analysis))],
                         lease_generation=c["lease_generation"])
        e.verify("w:analysis", "ver", True, **acceptance_binding(out))
        return e, analysis, summary

    def test_rev012_001_corrupt_dependency_blocks_claim_and_verify(self):
        with tempfile.TemporaryDirectory() as d:
            e, analysis, summary = self._workflow(d)
            analysis.write_text('{"findings": CORRUPT')
            with self.assertRaises(EngineError):  # dependents invalidated
                e.claim("w:summary", "maker", "dev")
        with tempfile.TemporaryDirectory() as d:
            e, analysis, summary = self._workflow(d)
            c = e.claim("w:summary", "maker", "dev")
            out = e.complete("w:summary", "maker",
                             {"artifact_path": str(summary),
                              "artifact_sha256": sha(summary),
                              "analysis_sha256": sha(analysis)},
                             evidence=EV, lease_generation=c["lease_generation"])
            analysis.write_text('{"findings": CORRUPT')  # corrupt pre-verify
            with self.assertRaises(EngineError):
                e.verify("w:summary", "ver", True, **acceptance_binding(out))
            shown = e.status()["tasks"]["w:summary"]
            self.assertEqual(shown["status"], "invalidated", shown)
            self.assertEqual(shown["recorded_status"], "done", shown)

    def test_rev012_002_summary_digest_swap_and_linkage(self):
        with tempfile.TemporaryDirectory() as d:
            e, analysis, summary = self._workflow(d)
            c = e.claim("w:summary", "maker", "dev")
            # summary declares ANALYSIS digest as its own artifact_sha256
            with self.assertRaises(EngineError):
                e.complete("w:summary", "maker",
                           {"artifact_path": str(summary),
                            "artifact_sha256": sha(analysis),
                            "analysis_sha256": sha(analysis)},
                           evidence=EV, lease_generation=c["lease_generation"])
            # evidence artifact digest != output artifact digest
            with self.assertRaises(EngineError):
                e.complete("w:summary", "maker",
                           {"artifact_path": str(summary),
                            "artifact_sha256": sha(summary)},
                           evidence=[dict(EV[0],
                                          artifact_sha256=sha(analysis))],
                           lease_generation=c["lease_generation"])
            # source linkage does not match dependency artifact
            other = pathlib.Path(d) / "other.json"; other.write_text("{}")
            with self.assertRaises(EngineError):
                e.complete("w:summary", "maker",
                           {"artifact_path": str(summary),
                            "artifact_sha256": sha(summary),
                            "source_sha256": sha(other)},
                           evidence=EV, lease_generation=c["lease_generation"])
            # positive control: correct identity + linkage verifies
            out = e.complete("w:summary", "maker",
                             {"artifact_path": str(summary),
                              "artifact_sha256": sha(summary),
                              "analysis_sha256": sha(analysis),
                              "source_sha256": sha(analysis)},
                             evidence=[dict(EV[0],
                                            artifact_sha256=sha(summary))],
                             lease_generation=c["lease_generation"])
            e.verify("w:summary", "ver", True, **acceptance_binding(out))
            self.assertEqual(e.status()["tasks"]["w:summary"]["status"],
                             "verified")
            # post-verification modification: REV015-004 persisted
            # invalidation on reload (never verified, never a brick);
            # restoring bytes without fresh review stays invalidated
            summary.write_text(json.dumps({"summary": "tampered"}))
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            self.assertEqual(e2.status()["tasks"]["w:summary"]["status"],
                             "invalidated")
            summary.write_text(json.dumps({"summary": "ok"}))
            self.assertEqual(e2.status()["tasks"]["w:summary"]["status"],
                             "invalidated")

    def test_missing_empty_invalid_json_rejected_at_complete(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d); e = engine(d)
            c = e.claim("w:a", "maker", "dev")
            empty = p / "empty.json"; empty.write_bytes(b"")
            bad = p / "bad.json"; bad.write_text("{not json")
            for path, digest in ((p / "missing.json", "a" * 64),
                                 (empty, sha(empty)), (bad, sha(bad))):
                with self.assertRaises(EngineError, msg=str(path)):
                    e.complete("w:a", "maker",
                               {"artifact_path": str(path),
                                "artifact_sha256": digest},
                               evidence=EV,
                               lease_generation=c["lease_generation"])
            self.assertEqual(e.status()["tasks"]["w:a"]["status"], "running")

class MandatoryBindingAndDecisions(unittest.TestCase):
    def test_five_field_legacy_binding_fails_after_criteria_change(self):
        m = machine(); t = done(m, human_approval_required=True)
        five = dict(expected_task_id=t["id"],
                    expected_contract_id=t["contract_id"],
                    expected_output_hash=t["output_hash"],
                    expected_attempt=t["attempts"],
                    expected_lease_generation=t["completed_lease_generation"])
        m.change_criteria(["c", "docs"], reviewed_by="rev")
        m.add_evidence("t", "maker",
                       [dict(EV[0], command="make test v2")])
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, human_approver="human1",
                     human_approved=True, **five)
        # fresh complete binding + human decision succeeds
        m.verify("t", "ver", True, human_approver="human1",
                 human_approved=True, **bind(m, m.state["tasks"]["t"]))
        self.assertEqual(m.state["tasks"]["t"]["status"], "verified")

    def test_every_binding_field_and_decision_id_mandatory_unique(self):
        m = machine(); t = done(m); full = bind(m, t)
        for key in list(full):
            partial = {k: v for k, v in full.items() if k != key}
            with self.assertRaises(InvariantError, msg=key):
                m.verify("t", "ver", True, **partial)
        m.verify("t", "ver", True, **full)
        # decision_id reuse on another task is rejected
        t2 = done(m, "u"); reuse = bind(m, t2)
        reuse["decision_id"] = full["decision_id"]
        with self.assertRaises(InvariantError):
            m.verify("u", "ver", True, **reuse)
        with self.assertRaises(InvariantError):  # reject path too
            m.verify("u", "ver", False, "no", **reuse)
        m.verify("u", "ver", True, **bind(m, t2))  # positive

    def test_human_decision_record_persisted_state_and_chain(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d, [{"id": "a", "title": "A", "role": "dev",
                            "human_approval_required": True}])
            c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                             lease_generation=c["lease_generation"])
            binding = acceptance_binding(out)
            e.verify("w:a", "ver", True, human_approver="human1",
                     human_approved=True, **binding)
            st = e.status(); did = binding["decision_id"]
            self.assertIn(did, st["decisions"])
            self.assertIn(did, st["human_decisions"])
            rec = st["human_decisions"][did]
            for key in ("task_id", "contract_id", "criteria_hash",
                        "criteria_version", "evidence_generation",
                        "output_hash", "attempt", "lease_generation",
                        "human"):
                self.assertIn(key, rec)
            chain = [json.loads(l) for l in
                     pathlib.Path(d, "ev.jsonl").read_text().splitlines()]
            verified = [x for x in chain if x["event"] == "verified"][-1]
            self.assertEqual(verified["detail"]["decision_id"], did)
            self.assertEqual(
                verified["detail"]["human_decision_record"]["human"],
                "human1")
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")  # reload positive
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"],
                             "verified")
            # deleting the human-decision record is audit-visible
            state = json.loads(pathlib.Path(d, "s.json").read_text())
            state["human_decisions"] = {}
            pathlib.Path(d, "s.json").write_text(json.dumps(state))
            with self.assertRaises(EngineError):
                Engine(f"{d}/s.json", f"{d}/ev.jsonl")

class ExecutionSchema(unittest.TestCase):
    def test_strict_execution_identity(self):
        for rec in ({"command": "make", "success": True},
                    {"status": "NOT TESTED"}, {"status": "IN PROGRESS"},
                    {"exit_code": 0}, {"command": "make", "exit_code": 0},
                    {"command": " ", "exit_code": 0, "success": True}):
            self.assertTrue(execution_failure(rec), rec)
        self.assertIsNone(execution_failure(
            {"command": "make", "exit_code": 0, "success": True,
             "status": "PASS"}))
        bad = [
            [{"result": "PASS", "dependency_mode": "real",
              "command": "make", "success": True}],               # no exit
            [{"result": "PASS", "dependency_mode": "real",
              "command": "make", "exit_code": 0, "success": True,
              "status": "NOT TESTED"}],
            [{"result": "PASS", "dependency_mode": "real",
              "command": "make", "exit_code": 0, "success": True,
              "status": "IN PROGRESS"}],
            [{"result": "PASS", "dependency_mode": "real",
              "exit_code": 0, "success": True}],                  # no command
            [{"result": "PASS", "dependency_mode": "real",
              "command": "make", "exit_code": 0, "success": True,
              "provider": "mock"}],                               # mock as real
            [{"result": "PASS", "dependency_mode": "real",
              "command": "make", "exit_code": 0, "success": True,
              "provider": "synthetic"}],
        ]
        for ev in bad:
            m = machine(); t = done(m, requires_real=True, evidence=ev)
            with self.assertRaises(InvariantError, msg=repr(ev)):
                m.verify("t", "ver", True, **bind(m, t))
        m = machine(); t = done(m, requires_real=True)  # positive
        m.verify("t", "ver", True, **bind(m, t))

    def test_validator_spaced_status_provider_decision_artifact(self):
        for status in ("NOT TESTED", "IN PROGRESS"):
            g = good(); g["evidence"][0]["status"] = status
            self.assertTrue(validate(g), status)
        g = good(); g["evidence"][0]["provider"] = "mock"
        g["evidence"][1]["provider"] = "synthetic"
        g["claims"][0]["requires_real"] = True
        self.assertIn("F18", {c for c, _ in validate(g)})
        g = good(); del g["review"]["decision_id"]
        self.assertIn("REV010-004", {c for c, _ in validate(g)})
        g = good(); g["evidence"][0].pop("success")
        self.assertTrue(validate(g))  # success identity mandatory
        with tempfile.TemporaryDirectory() as d:
            art = pathlib.Path(d) / "a.json"; art.write_text("{}")
            g = good()
            g["evidence"][0].update(artifact_path=str(art),
                                    artifact_sha256="b" * 64)
            self.assertIn("REV012-002", {c for c, _ in validate(g)})
        self.assertEqual(validate(good()), [])  # positive

class PrivilegedRegistration(unittest.TestCase):
    def test_ordinary_interface_cannot_mint_privileged(self):
        m = InvariantMachine(new_state(criteria=["c"]))
        for role in ("verifier", "reviewer", "approver", "human", "admin"):
            with self.assertRaises(InvariantError, msg=role):
                m.register_agent(f"sneaky-{role}", role=role)
            with self.assertRaises(InvariantError, msg=role):
                m.register_agent(f"sneaky-{role}", role=role,
                                 authority="ver")  # not admin
        m.register_agent("ver", role="verifier", authority="admin")
        m.register_agent("maker", role="dev")  # ordinary role fine
        with self.assertRaises(InvariantError):  # admin cannot self-mint
            m.register_agent("admin", role="verifier", authority="admin")

    def test_revocation_blocks_verify_and_resurrection(self):
        m = machine(); t = done(m)
        with self.assertRaises(InvariantError):  # revoke needs admin
            m.revoke_agent("ver", authority="maker")
        m.revoke_agent("ver", authority="admin")
        with self.assertRaises(InvariantError):
            m.verify("t", "ver", True, **bind(m, t))
        with self.assertRaises(InvariantError):
            m.register_agent("ver", role="verifier", authority="admin")
        m.register_agent("ver2", role="verifier", authority="admin")
        m.verify("t", "ver2", True, **bind(m, t))  # positive
        with tempfile.TemporaryDirectory() as d:  # engine + restart
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                             lease_generation=c["lease_generation"])
            e.revoke_agent("ver", authority="admin")
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            with self.assertRaises(EngineError):
                e2.verify("w:a", "ver", True, **acceptance_binding(out))

class PersistenceRecovery(unittest.TestCase):
    def test_combined_dirsync_and_rollback_failure_recovers(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                             lease_generation=c["lease_generation"])
            orig_fsync, orig_replace = os.fsync, os.replace
            state_path = pathlib.Path(d) / "s.json"
            flag = {"fail_replace": False}
            def fsync(fd):
                import stat
                if stat.S_ISDIR(os.fstat(fd).st_mode) and \
                        '"status": "verified"' in state_path.read_text():
                    flag["fail_replace"] = True
                    raise OSError("injected directory-sync failure")
                return orig_fsync(fd)
            def replace(src, dst):
                if flag["fail_replace"] and pathlib.Path(dst) == state_path:
                    raise OSError("injected rollback replacement failure")
                return orig_replace(src, dst)
            os.fsync, os.replace = fsync, replace
            try:
                with self.assertRaises(OSError):
                    e.verify("w:a", "ver", True, **acceptance_binding(out))
            finally:
                os.fsync, os.replace = orig_fsync, orig_replace
            # restart recovers last-known-good pair, retry succeeds
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"], "done")
            self.assertTrue(e2.chain_valid())
            t = e2.status()["tasks"]["w:a"]
            e2.verify("w:a", "ver", True, **acceptance_binding(t))
            self.assertEqual(Engine(f"{d}/s.json", f"{d}/ev.jsonl")
                             .status()["tasks"]["w:a"]["status"], "verified")

    def test_both_pairs_corrupt_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                       lease_generation=c["lease_generation"])
            # simulate interrupted transaction with corrupt backup+primary
            pathlib.Path(d, "s.json.journal").write_text(json.dumps({
                "backup_state_exists": True, "backup_evidence_exists": True,
                "backup_state_sha256": "a" * 64,
                "backup_evidence_sha256": "b" * 64,
                "intended_state_sha256": None,
                "intended_evidence_sha256": None}))
            pathlib.Path(d, "s.json.bak").write_text("{corrupt")
            pathlib.Path(d, "s.json").write_text("{corrupt")
            with self.assertRaises(EngineError):
                Engine(f"{d}/s.json", f"{d}/ev.jsonl")

class MutationAndProbe(unittest.TestCase):
    def test_wrong_probe_marker_is_error_not_killed(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "mod.py").write_text("def f():\n    return True\n")
            cases = [
                {"id": "exact", "file": "mod.py", "old": "return True",
                 "new": "return False",
                 "probe": 'from mod import f\nassert f(), "PROBE_ASSERT:exact"\n'},
                {"id": "wrong-marker", "file": "mod.py",
                 "old": "return True", "new": "return False",
                 "probe": 'from mod import f\nassert f(), "PROBE_ASSERT:wrong"\n'},
            ]
            results = {r["id"]: r for r in mutation_check.run(root, cases)}
            self.assertEqual(results["exact"]["status"], "KILLED", results)
            self.assertEqual(results["wrong-marker"]["status"], "ERROR",
                             results)

    def test_probe_fixture_failure_fails_not_all_blocked(self):
        probe = ROOT / "reviews/independent/probe_rev010.py"
        env = dict(os.environ, AURA_PROBE_SELFTEST_FIXTURE_FAIL="1")
        r = subprocess.run([sys.executable, str(probe)],
                           capture_output=True, text=True, timeout=120,
                           env=env)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("FIXTURE-FAIL", r.stdout)
        self.assertNotIn("ALL BLOCKED AS EXPECTED", r.stdout)
        r = subprocess.run([sys.executable, str(probe)],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ALL BLOCKED AS EXPECTED", r.stdout)

if __name__ == "__main__":
    unittest.main()
